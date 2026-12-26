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
$pconfig['pfb_dns_cache_max']		= PfbConfig::read('dns/pfb_dns_cache_max');
$pconfig['pfb_dns_cache_size']		= PfbConfig::read('dns/pfb_dns_cache_size');
$pconfig = array_merge($pconfig, pfb_dns_limits_read());	// issue #5728
// issue #5744: pfB-ZTA. A stored interface that is disabled now stays on offer, so that a save does not end its protection
$pconfig['pfb_zta_mode']		= PfbConfig::read('dns/pfb_zta_mode');
$pconfig['pfb_zta_interfaces']		= pfb_dns_proxy_tokens((string) PfbConfig::read('dns/pfb_zta_interfaces'));
$options_zta_interfaces = array_diff_key(get_configured_interface_with_descr(), ['wan' => TRUE]);
foreach ($pconfig['pfb_zta_interfaces'] as $pfb_zta_interface) {
	$options_zta_interfaces[$pfb_zta_interface] ??= "{$pfb_zta_interface} (not currently available)";
}
$pconfig['pfb_zta_exempt']		= (string) PfbConfig::read('dns/pfb_zta_exempt');
$pfb_zta_aliases = pfb_policy_alias_names();
$options_zta_exempt = ['' => gettext('None')] + array_combine($pfb_zta_aliases, $pfb_zta_aliases);
$options_zta_exempt[$pconfig['pfb_zta_exempt']] ??= "{$pconfig['pfb_zta_exempt']} (not currently available)";

$pconfig['pfb_py_reply'] = PfbConfig::read('dnsbl/pfb_py_reply');
$pconfig['pfb_dns_listen_vip'] = PfbConfig::read('gen/pfb_dns_listen_vip');
$pconfig['pfb_dns_listen_vip_only'] = PfbConfig::read('gen/pfb_dns_listen_vip_only');
$pconfig['pfb_dns_listen_vip4'] = PfbConfig::read('gen/pfb_dns_listen_vip4') ?: 'none';
$pconfig['pfb_dns_listen_vip6'] = PfbConfig::read('gen/pfb_dns_listen_vip6') ?: 'none';
$pconfig['pfb_dns_listen_interface'] = PfbConfig::read('gen/pfb_dns_listen_interface');
$options_dns_listen_interface = array_merge(array('lo0' => 'Localhost'), pfb_build_if_list(FALSE, FALSE));
$options_dns_listen_vip4 = array_merge(pfb_get_vip_options(AF_INET), array('auto' => gettext('Create VIP automatically')));
$options_dns_listen_vip6 = array_merge(pfb_get_vip_options(AF_INET6), array('auto' => gettext('Create VIP automatically')));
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
	$pfb_dns_text_fields = ['pfb_dns_mode', 'pfb_dns_servers', 'pfb_dns_transport', 'pfb_dns_cache_max', 'pfb_dns_cache_size', 'pfb_zta_mode', 'pfb_zta_exempt', ...array_keys(pfb_dns_limits())];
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
			$input_errors[] = gettext('DNS General: invalid selection.');
			$value = '';
		}
		$pconfig[$field] = pfb_sanitize_text($value);
	}
	$input_errors = array_merge($input_errors, pfb_validate_zta_post($_POST, array_map('strval', array_keys($options_zta_interfaces)),
		array_map('strval', array_keys($options_zta_exempt))));
	$pconfig['pfb_py_reply'] = pfb_filter($_POST['pfb_py_reply'] ?? '', PFB_FILTER_ON_OFF, 'dnsbl') ?: '';
	$pconfig['pfb_dns_listen_vip'] = pfb_filter($_POST['pfb_dns_listen_vip'] ?? '', PFB_FILTER_ON_OFF, 'gen') ?: '';
	$pconfig['pfb_dns_listen_vip_only'] = pfb_filter($_POST['pfb_dns_listen_vip_only'] ?? '', PFB_FILTER_ON_OFF, 'gen') ?: '';
	$pconfig['pfb_dns_listen_interface'] = pfb_filter($pconfig['pfb_dns_listen_interface'], PFB_FILTER_WORD, 'gen') ?: 'lo0';
	foreach (array('pfb_dns_listen_vip4' => $options_dns_listen_vip4, 'pfb_dns_listen_vip6' => $options_dns_listen_vip6,
		'pfb_dns_listen_interface' => $options_dns_listen_interface) as $field => $options) {
		if (!array_key_exists($pconfig[$field], $options)) {
			$input_errors[] = gettext('DNS General: select an available VIP and interface.');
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
			    'dns/pfb_dns_cache_max' => (string) (int) $_POST['pfb_dns_cache_max'], 'dns/pfb_dns_cache_size' => (string) (int) $_POST['pfb_dns_cache_size']];
			$pfb_dns_values += ['dns/pfb_zta_mode' => $_POST['pfb_zta_mode'], 'dns/pfb_zta_interfaces' => implode(',', $_POST['pfb_zta_interfaces'] ?? []),
			    'dns/pfb_zta_exempt' => $_POST['pfb_zta_exempt']];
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
			pfb_dns_hold(pfb_dns_on() ? $pfb_dns_serves : NULL);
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
				$input_errors[] = gettext('DNS settings saved, but the Resolver VIP or its DHCP/RA advertisement could not be written. The next save, or pfBlockerNG itself within 15 minutes, tries again.');
			}
		} elseif (!$input_errors) {
			pfb_dns_config_write_failed($pfb_written);	// the state of pfB-ZTA below is by the stored Mode
			$input_errors[] = gettext('DNS: the configuration could not be written, so these settings were not saved. Save again in a moment.');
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

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('DNS'), gettext('General'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');
if ($input_errors) {
	print_input_errors($input_errors);
}
$get_req = pfb_alerts_default_page();
$tab_array = array();
$tab_array[] = array(gettext('General'), FALSE, '/pfblockerng/pfblockerng_general.php');
$tab_array[] = array(gettext('IP'), FALSE, '/pfblockerng/pfblockerng_ip.php');
$tab_array[] = array(gettext('DNS'), TRUE, '/pfblockerng/pfblockerng_dns_general.php');
$tab_array[] = array(gettext('Update'), FALSE, '/pfblockerng/pfblockerng_update.php');
$tab_array[] = array(gettext('Reports'), FALSE, "/pfblockerng/pfblockerng_alerts.php{$get_req}");
$tab_array[] = array(gettext('Feeds'), FALSE, '/pfblockerng/pfblockerng_feeds.php');
$tab_array[] = array(gettext('Logs'), FALSE, '/pfblockerng/pfblockerng_log.php');
$tab_array[] = array(gettext('Diagnostics'), FALSE, '/pfblockerng/pfblockerng_diagnostics.php');
$tab_array[] = array(gettext('Sync'), FALSE, '/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
pfb_wizard_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);
$tab_array = array();
$tab_array[] = array(gettext('General'), TRUE, '/pfblockerng/pfblockerng_dns_general.php');
$tab_array[] = array(gettext('Status'), FALSE, '/pfblockerng/pfblockerng_dns_status.php');
$tab_array[] = array(gettext('DNSBL'), FALSE, '/pfblockerng/pfblockerng_dnsbl.php');
$tab_array[] = array(gettext('DNSBL Groups'), FALSE, '/pfblockerng/pfblockerng_category.php?type=dnsbl');
$tab_array[] = array(gettext('DNSBL Category'), FALSE, '/pfblockerng/pfblockerng_blacklist.php');
$tab_array[] = array(gettext('DNSBL SafeSearch'), FALSE, '/pfblockerng/pfblockerng_safesearch.php');
$tab_array[] = array(gettext('User Groups'), FALSE, '/pfblockerng/pfblockerng_user_groups.php');
$tab_array[] = array(gettext('Group Policies'), FALSE, '/pfblockerng/pfblockerng_group_policies.php');
display_top_tabs($tab_array, TRUE);
if (($_GET['checkservers'] ?? '') === '1') {
	print_info_box(gettext('The DNS settings are saved.') . ' <a href="/pfblockerng/pfblockerng_dns_status.php">' . gettext('See DNS &gt; Status to check the servers')
	    . '</a>.', 'success', FALSE);
}
if (is_file($pfb['core_settings_failed'])) {
	print_info_box(sprintf(gettext('The saved settings are not in use yet: %s. pfBlockerNG tries again within 15 minutes. If this message stays, check <strong>pfb_core</strong> in <strong>Status &gt; Services</strong>.'), htmlspecialchars((string) file_get_contents($pfb['core_settings_failed']))), 'warning', FALSE);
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

$form = new Form('Save DNS settings');

$section = new Form_Section('pfB-DNS Settings');
$section->addInput(new Form_Checkbox(
	'pfb_dns',
	gettext('pfB-DNS'),
	'Enable',
	pfb_cfg_toggle_read($pconfig['pfb_dns']) === PfbToggle::On,
	'on'
))->setHelp('Answer client DNS queries with <strong>pfB-DNS</strong>, which <strong>DNSBL</strong> and encrypted DNS need. Default: <strong>Disabled</strong>.'
		. '<div class="infoblock"><p>With <strong>DNSBL</strong> enabled, <strong>pfB-DNS</strong> answers blocked names itself. It forwards other queries as <strong>Mode</strong> says. Turning <strong>pfB-DNS</strong> off stops <strong>DNSBL</strong> and keeps its setting.</p>'
		. '<p><strong>When changes apply</strong></p>'
		. '<p>The settings on this page take effect when saved. A change of one of these also starts an <strong>Update</strong>, which applies it to DNSBL and to the DNS redirect and DoT/DoQ block rules:</p>'
		. '<ul>'
		. '<li><strong>pfB-DNS</strong>, its <strong>Mode</strong> or its <strong>DNS Interface(s)</strong>.</li>'
		. '<li><strong>Resolver addresses</strong>.</li>'
		. '<li>With a manual XMLRPC sync: the <strong>IPv4 VIP</strong> (scope <strong>Policy and lists</strong> or <strong>All settings</strong>).</li>'
		. '<li>With a manual XMLRPC sync: the DoT, DoH, DoQ and DDR settings (scope <strong>All settings</strong>).</li>'
		. '</ul>'
		. '<p><strong>DNS Resolver</strong></p>'
		. '<ul>'
		. '<li>In <strong>Unbound</strong> mode, <strong>pfB-DNS</strong> serves only while the DNS Resolver is enabled. It takes the Resolver\'s <strong>Listen Port</strong>, also for the firewall\'s own lookups.</li>'
		. '<li>Meanwhile the Resolver runs on the loopback ports <code>5353</code> and <code>5354</code> with its <strong>SSL/TLS Service</strong> off. Set up encrypted listeners with <strong>DoT</strong>, <strong>DoH</strong> and <strong>DoQ</strong> below.</li>'
		. '<li>In <strong>Standalone</strong> mode, the Resolver is stopped while <strong>pfB-DNS</strong> serves.</li>'
		. '<li>The Resolver\'s saved settings are never changed: whenever <strong>pfB-DNS</strong> does not serve, the Resolver keeps its port.</li>'
		. '<li>While the Resolver is not running in <strong>Unbound</strong> mode, <strong>pfB-DNS</strong> forwards to the fallback DNS servers (see <strong>Mode</strong>) and a notice says so.</li>'
		. '</ul>'
		. '<p><strong>pfB-DNS</strong> does not serve, and a notice says why, while the Resolver has one of these. Turning <strong>pfB-DNS</strong> off is never refused.</p>'
		. '<ul>'
		. '<li><strong>Listen Port</strong> <code>5353</code> or <code>5354</code>.</li>'
		. '<li>An <code>interface:</code>, <code>port:</code> or <code>include:</code> line in its <strong>Custom options</strong>.</li>'
		. '<li>An unclosed quote in its <strong>Custom options</strong>.</li>'
		. '</ul>'
		. '<p>When this page first loads or <strong>pfB-DNS</strong> is turned on, these settings are copied once from the DNS Resolver if they are unset:</p>'
		. '<ul>'
		. '<li>The DNS, DoT, DoH and DoQ interfaces.</li>'
		. '<li>The DoT setting and port. Choices already received through <strong>Sync</strong> are kept.</li>'
		. '<li>The certificate.</li>'
		. '</ul>'
		. '<p>Later Resolver changes do not change them.</p>'
		. '<p><strong>High availability</strong></p>'
		. '<ul>'
		. '<li>Save the same setting on both nodes: where <strong>Sync Scope</strong> includes it, the primary\'s setting replaces the secondary\'s at the next sync.</li>'
		. '<li>The <strong>pfB-DNS</strong> switch, <strong>Resolver addresses</strong> and <strong>VIP-only mode</strong> follow <strong>Sync Scope</strong>. Its help says when the receiver applies them.</li>'
		. '<li><strong>DNS Name</strong>, <strong>SSL/TLS Certificate</strong> and the interface selections stay local.</li>'
		. '<li><strong>Forwarding</strong>, <strong>Zero Trust</strong> and <strong>Advanced Settings</strong> stay local.</li>'
		. '</ul></div>');

$section->addInput(new Form_Select(
	'pfb_dns_interface',
	gettext('DNS Interface(s)'),
	$pconfig['pfb_dns_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', gettext('DNS Interface(s)'))
  ->setHelp('Interfaces and VIPs that serve plain DNS, on the DNS Resolver\'s <strong>Listen Port</strong>; at least one is required.'
		. '<div class="infoblock"><ul>'
		. '<li><strong>Localhost</strong>: loopback only.</li>'
		. '<li><strong>All</strong>: every firewall address except link-local ones.</li>'
		. '<li>Automatically created <strong>Resolver VIPs</strong> always serve plain DNS on port <code>53</code> and need no selection here.</li>'
		. '</ul></div>');

// None first: with no stored certificate the select must not preselect (and a whole-form save then store) the first certificate.
if ($options_dns_cert) {
	$section->addInput(new Form_Select(
		'pfb_dns_sslcertref',
		gettext('SSL/TLS Certificate'),
		$pconfig['pfb_dns_sslcertref'] ?? '',
		['' => gettext('None')] + $options_dns_cert
	))->setHelp('Server certificate for DoT, DoH and DoQ. The CA chain is determined automatically.');
} else {
	$section->addInput(new Form_StaticText(
		gettext('SSL/TLS Certificate'),
		sprintf(
			gettext('No Certificates have been defined. A certificate is required before SSL/TLS can be enabled. %1$s Create or Import %2$s a Certificate.'),
			'<a href="system_certmanager.php">',
			'</a>'
		)
	));
}

$section->addInput(new Form_Input(
	'pfb_dns_name',
	gettext('DNS Name'),
	'text',
	$pconfig['pfb_dns_name'],
	[ 'placeholder' => 'fw.example.lan' ]
))->setAttribute('aria-label', gettext('DNS Name'))
  ->setHelp('Host name of this firewall for encrypted DNS, for example <code>fw.example.lan</code>. <strong>DoT</strong>, <strong>DoH</strong>, <strong>DoQ</strong> and <strong>DDR</strong> require it.'
		. '<div class="infoblock"><ul>'
		. '<li>The <strong>SSL/TLS Certificate</strong> must include this name as a DNS name (SAN).</li>'
		. '<li><strong>DDR</strong> gives clients this name for the encrypted services.</li>'
		. '<li><strong>pfB-DNS</strong> answers <code>A</code> and <code>AAAA</code> queries for it with the addresses of the interface or VIP the query arrived on.</li>'
		. '<li>In <strong>VIP-only mode</strong>, the name always resolves to the selected <strong>Resolver VIPs</strong>.</li>'
		. '<li>It may stay blank for plain DNS only, or when you turn <strong>pfB-DNS</strong> off.</li>'
		. '</ul></div>');
$form->add($section);

// issue #4298: where pfB-DNS sends what it does not answer itself
$section = new Form_Section('Forwarding');
$section->addInput(new Form_Select(
	'pfb_dns_mode',
	gettext('Mode'),
	$pconfig['pfb_dns_mode'] ?: 'unbound',
	['unbound' => gettext('Unbound'), 'standalone' => gettext('Standalone')]
))->setHelp('Where <strong>pfB-DNS</strong> sends the queries it does not answer itself. Default: <strong>Unbound</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li><strong>Unbound</strong>: to the DNS Resolver, which resolves them with its own settings. Upstream blocks are not reported in this mode.</li>'
		. '<li><strong>Standalone</strong>: to the servers below. The DNS Resolver is stopped while <strong>pfB-DNS</strong> serves, and comes back as configured when <strong>pfB-DNS</strong> stops or is turned off.</li>'
		. '</ul>'
		. '<p>In <strong>Unbound</strong> mode, while the Resolver does not answer, a notice is raised and <strong>pfB-DNS</strong> tries these servers in order:</p>'
		. '<ol>'
		. '<li>The <strong>System &gt; General Setup</strong> servers.</li>'
		. '<li>The servers learned from DHCP, PPP or OpenVPN, when the DNS server list may be overridden.</li>'
		. '<li>Quad9, Cloudflare and Google.</li>'
		. '</ol>'
		. '<p>In both modes, domain overrides go to their own servers, and <strong>pfB-DNS</strong> answers these local names and their reverse (PTR) records itself:</p>'
		. '<ul>'
		. '<li>Host overrides.</li>'
		. '<li>Static DHCP mappings and Kea leases.</li>'
		. '<li>The firewall\'s own name.</li>'
		. '</ul></div>');
$section->addInput(new Form_Select(
	'pfb_dns_servers',
	gettext('DNS servers'),
	$pconfig['pfb_dns_servers'] ?: 'system',
	['system' => gettext('System defaults'), 'custom' => gettext('Custom')]
))->setHelp('Servers <strong>pfB-DNS</strong> uses in <strong>Standalone</strong> mode. Default: <strong>System defaults</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li><strong>System defaults</strong>: the DNS servers and their hostnames in <strong>System &gt; General Setup</strong>. Servers learned from DHCP, PPP or OpenVPN are added when the DNS server list may be overridden and <strong>System transport</strong> is <strong>Normal</strong>.</li>'
		. '<li><strong>Custom</strong>: the custom servers below.</li>'
		. '</ul></div>');
// issue #4410: the System servers share one transport; each custom server row has its own
$pfb_dns_transports = pfb_dns_transport_options();
$section->addInput(new Form_Select(
	'pfb_dns_transport',
	gettext('System transport'),
	$pconfig['pfb_dns_transport'] ?: 'normal',
	$pfb_dns_transports
))->setHelp('How <strong>pfB-DNS</strong> connects to the <strong>System &gt; General Setup</strong> servers and, in <strong>Unbound</strong> mode, to all fallback servers. Default: <strong>Normal</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li><strong>Normal</strong>: plain DNS over UDP, then TCP for a truncated reply.</li>'
		. '<li><strong>Encrypted (Auto)</strong>: DoQ, then DoH (HTTP/3, then HTTP/2), then DoT. Each server keeps the first that answers until it fails.</li>'
		. '<li><strong>Encrypted (DoQ)</strong> or <strong>Encrypted (DoT)</strong>: that transport only.</li>'
		. '<li><strong>Encrypted (DoH)</strong>: HTTP/3, then HTTP/2, keeping the one that answers.</li>'
		. '</ul>'
		. '<p>The encrypted choices never fall back to plain DNS. They leave out the servers learned from DHCP, PPP or OpenVPN, which have no hostname for TLS.</p>'
		. '<p>Each custom server has its own transport. <strong>DNS &gt; Status</strong> checks the servers in use.</p></div>');
// issue #4410: the custom servers, one row each: its transport, Hostname, IP Address and a description
$pfb_dns_rows = $pconfig['pfb_dns_custom_rows'] ?: [['transport' => 'normal', 'host' => '', 'address' => '', 'descr' => '']];
$pfb_dns_last = count($pfb_dns_rows) - 1;
foreach ($pfb_dns_rows as $pfb_dns_i => $pfb_dns_row) {
	$group = new Form_Group($pfb_dns_i === 0 ? gettext('Custom servers') : NULL);
	$group->addClass('repeatable');
	$pfb_dns_n = $pfb_dns_i + 1;	// the placeholders follow the row's transport; the page's script keeps them so
	$group->add(new Form_Select("pfb_dns_server_transport-{$pfb_dns_i}", NULL, $pfb_dns_row['transport'], $pfb_dns_transports))
	    ->setHelp($pfb_dns_i === $pfb_dns_last ? gettext('Transport') : NULL)->setWidth(2)->setAttribute('aria-label', sprintf(gettext('Server %d transport'), $pfb_dns_n));
	$pfb_dns_host = new Form_Input("pfb_dns_server_host-{$pfb_dns_i}", NULL, 'text', $pfb_dns_row['host'], ['placeholder' => in_array($pfb_dns_row['transport'],
	    ['auto', 'doh'], TRUE) ? 'dns.quad9.net or host:port' : 'dns.quad9.net', 'aria-label' => sprintf(gettext('Server %d hostname'), $pfb_dns_n)]);
	if ($pfb_dns_row['transport'] === 'normal') {
		$pfb_dns_host->addClass('hidden');	// a Normal server is its IP Address alone; the script shows a dash in its place
	}
	$group->add($pfb_dns_host)->setHelp($pfb_dns_i === $pfb_dns_last ? gettext('Hostname') : NULL)->setWidth(3);
	$group->add(new Form_Input("pfb_dns_server_address-{$pfb_dns_i}", NULL, 'text', $pfb_dns_row['address'], ['placeholder' => $pfb_dns_row['transport'] === 'normal'
	    ? '9.9.9.9' : '9.9.9.9 (optional)', 'aria-label' => sprintf(gettext('Server %d IP address'), $pfb_dns_n)]))
	    ->setHelp($pfb_dns_i === $pfb_dns_last ? gettext('IP Address') : NULL)->setWidth(2);
	$group->add(new Form_Input("pfb_dns_server_descr-{$pfb_dns_i}", NULL, 'text', $pfb_dns_row['descr'], ['placeholder' => gettext('Description'),
	    'aria-label' => sprintf(gettext('Server %d description'), $pfb_dns_n)]))
	    ->setHelp($pfb_dns_i === $pfb_dns_last ? gettext('Description') : NULL)->setWidth(2);
	$group->add(new Form_Button("deleterow{$pfb_dns_i}", gettext('Delete'), NULL, 'fa-solid fa-trash-can'))
	    ->removeClass('btn-primary')->addClass('btn-warning btn-xs')->setAttribute('type', 'button')	// Enter in a field saves, never deletes a row
	    ->setAttribute('aria-label', sprintf(gettext('Delete server %d'), $pfb_dns_n));
	$section->add($group);
}
$pfb_dns_add = new Form_Button('addrow', gettext('Add server'), NULL, 'fa-solid fa-plus');
$pfb_dns_add->removeClass('btn-primary')->addClass('btn-success btn-xs')->setAttribute('type', 'button');
$group = new Form_Group(NULL);
$group->add(new Form_StaticText(NULL, $pfb_dns_add))->setHelp('Used when <strong>DNS servers</strong> is <strong>Custom</strong>. Each row is tested as you type, and the result appears under it.'
		. '<div class="infoblock"><ul>'
		. '<li><strong>Transport</strong>: as in <strong>System transport</strong>.</li>'
		. '<li><strong>Hostname</strong>: the server\'s DNS name, checked against its certificate. Not used by <strong>Normal</strong>.</li>'
		. '<li><strong>IP Address</strong>: one IPv4 or IPv6 address, required for <strong>Normal</strong>. Without it, the hostname of an encrypted server is resolved through the System servers, then Quad9, Cloudflare and Google.</li>'
		. '</ul>'
		. '<p>DoQ and DoT use port <code>853</code>. For <strong>Encrypted (Auto)</strong> and <strong>Encrypted (DoH)</strong>, the hostname may include the DoH port (<code>host:port</code>); the DoH path is <code>/dns-query</code>.</p>'
		. '<p>Example: <strong>Encrypted (DoT)</strong>, <code>dns.quad9.net</code>, <code>9.9.9.9</code>.</p></div>');
$section->add($group);
$section->addInput(new Form_Input(
	'pfb_dns_cache_max',
	gettext('Maximum cache time'),
	'number',
	$pconfig['pfb_dns_cache_max'],
	['min' => 0, 'max' => 604800]
))->setHelp('Longest time, in seconds, a forwarded reply stays cached; <code>0</code> caches nothing. Default: <code>3600</code>.'
		. '<div class="infoblock">A reply is never kept beyond its own TTL. Replies from the DNS Resolver are not cached.</div>');
$section->addInput(new Form_Input(
	'pfb_dns_cache_size',
	gettext('Cache size'),
	'number',
	$pconfig['pfb_dns_cache_size'],
	['min' => 0, 'max' => 1000000]
))->setHelp('Most replies kept in the cache; <code>0</code> caches nothing. Default: <code>10000</code>.');
$form->add($section);

$section = new Form_Section('DNS over TLS (DoT)');
$section->addInput(new Form_Checkbox(
	'pfb_dns_dot',
	gettext('DoT'),
	'Enable',
	pfb_cfg_toggle_read($pconfig['pfb_dns_dot'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp('Encrypt client DNS traffic using TLS over TCP. Default: <strong>Disabled</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li>Enable <strong>pfB-DNS</strong>.</li>'
		. '<li>Set <strong>DNS Name</strong> and select an <strong>SSL/TLS Certificate</strong> covering that name.</li>'
		. '<li><strong>DNSBL</strong> filtering applies when enabled; DNSBL is not required.</li>'
		. '</ul></div>');

$section->addInput(new Form_Input(
	'pfb_dns_dot_port',
	gettext('IPv4 DoT Port'),
	'number',
	$pconfig['pfb_dns_dot_port'],
	[ 'min' => 1, 'max' => 65535, 'placeholder' => 'Enter DoT Listening Port' ]
))->setHelp('TCP port for the selected interfaces and VIPs, for example <code>853</code>. Automatically created <strong>Resolver VIPs</strong> always use <code>853</code>.');

$section->addInput(new Form_Input(
	'pfb_dns_dot_port6',
	gettext('IPv6 DoT Port'),
	'number',
	$pconfig['pfb_dns_dot_port6'],
	[ 'min' => 1, 'max' => 65535 ]
))->setHelp(gettext('Empty: use the IPv4 port.'));

$section->addInput(new Form_Select(
	'pfb_dns_dot_interface',
	gettext('DoT Interface(s)'),
	$pconfig['pfb_dns_dot_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', gettext('DoT Interface(s)'))
  ->setHelp('Interfaces and VIPs DoT listens on; at least one is required. Automatically created <strong>Resolver VIPs</strong> listen on port <code>853</code> without being selected.');
$form->add($section);

$section = new Form_Section('DNS over HTTPS (DoH)');
$section->addInput(new Form_Checkbox(
	'pfb_dns_doh',
	gettext('DoH'),
	'Enable',
	pfb_cfg_toggle_read($pconfig['pfb_dns_doh'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp('Serve encrypted client DNS over HTTPS at <code>/dns-query</code>. Default: <strong>Disabled</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li>Enable <strong>pfB-DNS</strong>.</li>'
		. '<li>Set <strong>DNS Name</strong> and select an <strong>SSL/TLS Certificate</strong> covering that name.</li>'
		. '<li><strong>DNSBL</strong> filtering applies when enabled; DNSBL is not required.</li>'
		. '<li>Configure <strong>DoH Trusted Front Ends</strong> only when a trusted reverse proxy supplies client addresses.</li>'
		. '</ul></div>');

$section->addInput(new Form_Input(
	'pfb_dns_doh_port',
	gettext('IPv4 DoH Port'),
	'number',
	$pconfig['pfb_dns_doh_port'],
	[ 'min' => 1, 'max' => 65535, 'placeholder' => 'Enter DoH Listening Port' ]
))->setHelp('TCP port for the selected interfaces and VIPs, for example <code>4443</code>. Automatically created <strong>Resolver VIPs</strong> always use <code>443</code>.');

$section->addInput(new Form_Input(
	'pfb_dns_doh_port6',
	gettext('IPv6 DoH Port'),
	'number',
	$pconfig['pfb_dns_doh_port6'],
	[ 'min' => 1, 'max' => 65535 ]
))->setHelp(gettext('Empty: use the IPv4 port.'));

$section->addInput(new Form_Select(
	'pfb_dns_doh_interface',
	gettext('DoH Interface(s)'),
	$pconfig['pfb_dns_doh_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', gettext('DoH Interface(s)'))
  ->setHelp('Interfaces and VIPs DoH listens on; at least one is required. Automatically created <strong>Resolver VIPs</strong> listen on port <code>443</code> without being selected.');

$section->addInput(new Form_Input(
	'pfb_dns_doh_trusted',
	gettext('DoH Trusted Front Ends'),
	'text',
	$pconfig['pfb_dns_doh_trusted'] ?? '',
	['placeholder' => 'IP addresses or CIDR prefixes (optional)']
))->setHelp('IP addresses or CIDR prefixes of reverse proxies trusted to send the client address, separated by spaces or commas. Default: blank, none trusted.'
		. '<div class="infoblock"><p>The client address is read from:</p>'
		. '<ul>'
		. '<li>A PROXY protocol v2 header (HAProxy <code>send-proxy-v2</code>).</li>'
		. '<li>An <code>X-Forwarded-For</code> header (HAProxy <code>option forwardfor</code>).</li>'
		. '</ul>'
		. '<p>For any other connection, DoH uses the address it comes from.</p></div>');
$form->add($section);

$section = new Form_Section('DNS over QUIC (DoQ)');
$section->addInput(new Form_Checkbox(
	'pfb_dns_doq',
	gettext('DoQ'),
	'Enable',
	pfb_cfg_toggle_read($pconfig['pfb_dns_doq'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp('Encrypt client DNS traffic using QUIC over UDP. Default: <strong>Disabled</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li>Enable <strong>pfB-DNS</strong>.</li>'
		. '<li>Set <strong>DNS Name</strong> and select an <strong>SSL/TLS Certificate</strong> covering that name.</li>'
		. '<li><strong>DNSBL</strong> filtering applies when enabled; DNSBL is not required.</li>'
		. '</ul></div>');

$section->addInput(new Form_Input(
	'pfb_dns_doq_port',
	gettext('IPv4 DoQ Port'),
	'number',
	$pconfig['pfb_dns_doq_port'],
	[ 'min' => 1, 'max' => 65535, 'placeholder' => 'Enter DoQ Listening Port' ]
))->setHelp('UDP port for the selected interfaces and VIPs, for example <code>853</code>. Automatically created <strong>Resolver VIPs</strong> always use <code>853</code>.');

$section->addInput(new Form_Input(
	'pfb_dns_doq_port6',
	gettext('IPv6 DoQ Port'),
	'number',
	$pconfig['pfb_dns_doq_port6'],
	[ 'min' => 1, 'max' => 65535 ]
))->setHelp(gettext('Empty: use the IPv4 port.'));

$section->addInput(new Form_Select(
	'pfb_dns_doq_interface',
	gettext('DoQ Interface(s)'),
	$pconfig['pfb_dns_doq_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', gettext('DoQ Interface(s)'))
  ->setHelp('Interfaces and VIPs DoQ listens on; at least one is required. Automatically created <strong>Resolver VIPs</strong> listen on port <code>853</code> without being selected.');
$form->add($section);

$section = new Form_Section('Discovery of Designated Resolvers (DDR)');
$section->addInput(new Form_Checkbox(
	'pfb_dns_ddr',
	gettext('DDR'),
	'Enable',
	pfb_cfg_toggle_read($pconfig['pfb_dns_ddr'] ?? NULL) === PfbToggle::On,
	'on'
))->setAttribute('aria-label', gettext('DDR'))
  ->setHelp('Let compatible clients discover this firewall\'s encrypted DNS services. Default: <strong>Disabled</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li>Enable <strong>pfB-DNS</strong> and set <strong>DNS Name</strong>.</li>'
		. '<li>Enable the <strong>DoT</strong>, <strong>DoH</strong> or <strong>DoQ</strong> services clients should discover.</li>'
		. '<li>Only running encrypted listeners on the queried DNS address are advertised.</li>'
		. '<li>Clients verifying <strong>DDR</strong> require an endpoint certificate covering the queried IP address.</li>'
		. '</ul><p>When disabled, these discovery queries are handled like any other query.</p></div>');

// issue #3694: where DDR advertises DoH on port 443, chosen among the DoH interfaces of the form (and the Resolver VIPs the operator chose)
$options_ddr_doh_443 = pfb_dns_proxy_ddr_doh_443_options($pconfig['pfb_dns_doh_interface'] ?? array());
$section->addInput(new Form_Select(
	'pfb_dns_ddr_doh_443_interfaces',
	gettext('Advertise DoH on port 443'),
	$pconfig['pfb_dns_ddr_doh_443_interfaces'] ?? [],
	$options_ddr_doh_443,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_ddr_doh_443) ?: '1')
  ->setAttribute('aria-label', gettext('Advertise DoH on port 443'))
  ->setHelp('Tell <strong>DDR</strong> clients to use <strong>DoH</strong> on port <code>443</code> for the selected interfaces or VIPs. Default: <strong>None</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li>Requires <strong>DDR</strong> and <strong>DoH</strong>.</li>'
		. '<li>A reverse proxy must already serve DoH on port <code>443</code>.</li>'
		. '<li>Does not change <strong>IPv4 DoH Port</strong> or <strong>IPv6 DoH Port</strong>.</li>'
		. '<li>Automatically created <strong>Resolver VIPs</strong> serve DoH directly on port <code>443</code> and need no selection here.</li>'
		. '</ul><p>Some clients do not accept a non-standard DoH port advertised through <strong>DDR</strong>.</p></div>');
$form->add($section);

$section = new Form_Section('DNS Reply Logging');
$section->addInput(new Form_Checkbox(
	'pfb_py_reply',
	gettext('DNS Reply Logging'),
	'Enable',
	pfb_dnsbl_toggle_enabled($pconfig['pfb_py_reply'] ?? NULL),
	'on'
))->setHelp('Log the DNS replies clients get, for <strong>Reports &gt; DNS Reply</strong>. Default: <strong>Enabled</strong>.<p><strong>Privacy:</strong> the log lists the names each client looked up. Disable it where that must not be recorded.</p>'
		. '<div class="infoblock"><p>Works only while <strong>pfB-DNS</strong> is enabled, with or without <strong>DNSBL</strong>. Names DNSBL blocks are in the DNSBL log instead. Each entry holds:</p>'
		. '<ul>'
		. '<li>The client and the name it asked for.</li>'
		. '<li>The reply type, TTL and answer.</li>'
		. '<li>The country of the answer.</li>'
		. '</ul></div>');
$form->add($section);

$section = new Form_Section('Resolver addresses');
$section->addInput(new Form_Checkbox(
	'pfb_dns_listen_vip',
	gettext('Resolver addresses'),
	'Enable',
	pfb_cfg_toggle_read($pconfig['pfb_dns_listen_vip'] ?? NULL) === PfbToggle::On,
	'on'
))->setAttribute('aria-label', gettext('Resolver addresses'))
  ->setHelp(gettext('Provide dedicated DNS service addresses, even when <strong>DNSBL</strong> and <strong>pfB-DNS</strong> are disabled. Default: <strong>Disabled</strong>.')
		. '<div class="infoblock"><p>' . gettext('The selected <strong>Resolver VIPs</strong> integrate with:') . '</p><ul>'
		. '<li>' . gettext('<strong>DNS Resolver</strong> — listening addresses.') . '</li>'
		. '<li>' . gettext('<strong>DHCPv4</strong> — advertised IPv4 DNS servers.') . '</li>'
		. '<li>' . gettext('<strong>DHCPv6</strong> — advertised IPv6 DNS servers.') . '</li>'
		. '<li>' . gettext('<strong>Router Advertisements</strong> — advertised IPv6 DNS servers.') . '</li>'
		. '</ul><p>' . gettext('Administrator-selected DNS servers are preserved. Page warnings identify affected DNS server lists.') . '</p></div>');
$group = new Form_Group(gettext('Resolver VIPs'));
$group->add(new Form_Select(
	'pfb_dns_listen_vip4',
	gettext('IPv4 VIP'),
	$pconfig['pfb_dns_listen_vip4'],
	$options_dns_listen_vip4
))->setWidth(4)->setHelp(gettext('IPv4 Virtual IP (optional)'));
$group->add(new Form_Select(
	'pfb_dns_listen_vip6',
	gettext('IPv6 VIP'),
	$pconfig['pfb_dns_listen_vip6'],
	$options_dns_listen_vip6
))->setWidth(4)->setHelp(gettext('IPv6 Virtual IP (optional)'));
$group->setHelp(gettext('On a selected VIP, port 443 may already be taken. On an automatically created VIP, port 443 is free.'));
$section->add($group);
$section->addInput(new Form_Select(
	'pfb_dns_listen_interface',
	gettext('Automatic VIP interface'),
	$pconfig['pfb_dns_listen_interface'],
	$options_dns_listen_interface
))->setHelp(gettext('Used only when the IPv4 or IPv6 VIP is <strong>Create VIP automatically</strong>. Default: <strong>Localhost</strong>.'));
$section->addInput(new Form_Checkbox(
	'pfb_dns_listen_vip_only',
	gettext('VIP-only mode'),
	'Enable',
	pfb_cfg_toggle_read($pconfig['pfb_dns_listen_vip_only'] ?? NULL) === PfbToggle::On,
	'on'
))->setAttribute('aria-label', gettext('VIP-only mode'))
  ->setHelp(gettext('Serve <strong>pfB-DNS</strong> only on the selected <strong>Resolver VIPs</strong>. Default: <strong>Disabled</strong>.')
		. '<p>' . gettext('<span class="text-danger"><strong>Warning:</strong></span> Reconfigure client DNS settings and DHCP/RA advertisements before enabling. Existing leases and custom DNS options are not migrated.') . '</p>'
		. '<div class="infoblock"><ul>'
		. '<li>' . gettext('Requires <strong>pfB-DNS</strong>, <strong>Resolver addresses</strong> and at least one available VIP.') . '</li>'
		. '<li>' . gettext('Removes ordinary interface listeners; internal loopback remains available.') . '</li>'
		. '<li>' . gettext('<strong>DNS Name</strong> resolves to the selected VIP address pair.') . '</li>'
		. '<li>' . gettext('Missing VIPs do not restore ordinary interface listeners.') . '</li>'
		. '</ul><p>' . gettext('Manually configured DNS port forwards may temporarily redirect queries from old firewall DNS addresses to the <strong>Resolver VIPs</strong>. For a permanent transition, update client DNS settings and DHCP/RA advertisements, then remove the temporary rules.') . '</p>'
		. '<p>' . gettext('This setting does not restrict the <strong>DNS Resolver</strong> while <strong>pfB-DNS</strong> is disabled.') . '</p></div>');
$form->add($section);

// issue #5744
$section = new Form_Section('Zero Trust (pfB-ZTA)');
$section->addInput(new Form_Select(
	'pfb_zta_mode',
	gettext('Mode'),
	$pconfig['pfb_zta_mode'],
	pfb_zta_modes()
))->setAttribute('aria-label', gettext('pfB-ZTA Mode'))
  ->setHelp(gettext('Finds new connections to addresses that <strong>pfB-DNS</strong> did not give the device. <strong>Enforce</strong> blocks them, so use <strong>Monitor</strong> first. A <a href="/pfblockerng/pfblockerng_group_policies.php">Group Policy</a> can set another mode for its clients. Default: <strong>Disabled</strong>.')
		. '<div class="infoblock"><ul>'
		. '<li>' . gettext('<strong>Tag only</strong>: tags every new connection.') . '</li>'
		. '<li>' . gettext('<strong>Monitor</strong>: also logs those to other addresses, as <strong>Match</strong> entries of the feed <code>pfB-ZTA</code> under <strong>Reports</strong>. Blocks nothing.') . '</li>'
		. '<li>' . gettext('<strong>Enforce</strong>: also rejects them. They are <strong>Block</strong> entries there. Before that, exempt what <strong>Monitor</strong> shows that your devices need.') . '</li>'
		. '</ul>'
		. '<p>' . gettext('Your own firewall rules can match the tags. Enter one in <strong>Tagged</strong>, under the rule\'s <strong>Advanced Options</strong>:') . '</p>'
		. '<ul>'
		. '<li>' . gettext('<code>pfb_zta_allowed</code>: <strong>pfB-DNS</strong> gave this device this address, or the connection is exempt.') . '</li>'
		. '<li>' . gettext('<code>pfb_zta_denied</code>: all other addresses.') . '</li>'
		. '</ul>'
		. '<p>' . gettext('Exempt are connections:') . '</p>'
		. '<ul>'
		. '<li>' . gettext('To the firewall itself and to the networks of interfaces without a gateway, also through a port forward, 1:1 NAT or NAT reflection.') . '</li>'
		. '<li>' . gettext('To the addresses in <strong>Exempt destinations</strong>, here or in a Group Policy of the client. Use it for networks behind another router or a VPN, and for addresses that a device connects to without a DNS lookup.') . '</li>'
		. '<li>' . gettext('From clients whose Group Policy sets the mode <strong>Off</strong>.') . '</li>'
		. '<li>' . gettext('From clients that a Group Policy with <strong>Bypass all</strong> applies to, unless a policy before it sets a mode, and from clients that have a temporary bypass.') . '</li>'
		. '</ul>'
		. '<p>' . gettext('Group Policies and temporary bypasses need <strong>DNSBL</strong> to be enabled.') . '</p>'
		. '<p>' . gettext('These connections count as denied too:') . '</p>'
		. '<ul>'
		. '<li>' . gettext('A device connects from a new address, for example a temporary IPv6 address, before its next DNS lookup. With <strong>Monitor</strong> or <strong>Enforce</strong>, usually only its first connections count as denied.') . '</li>'
		. '<li>' . gettext('A device behind another router asks from one address and connects from another.') . '</li>'
		. '<li>' . gettext('A device changed its MAC address since its last DNS lookup. To avoid that, turn off <strong>rotating MAC addresses</strong> for this network on the device.') . '</li>'
		. '<li>' . gettext('A device still uses a DNS reply from before pfB-ZTA was turned on or the firewall restarted.') . '</li>'
		. '</ul>'
		. '<p>' . gettext('Works only while <strong>pfB-DNS</strong> is enabled. Until it has started after a boot, connections have neither tag, and <strong>Enforce</strong> blocks nothing. If <strong>pfB-DNS</strong> cannot start, every connection counts as denied that is not exempt. If the pfBlockerNG Core service was restarted too, no Group Policy applies until <strong>pfB-DNS</strong> starts.') . '</p>'
		. '<p>' . gettext('<strong>Enforce</strong> keeps blocking while the pfBlockerNG Core service restarts after a crash. It is suspended, and blocks nothing, while the service is stopped, also for a restart by hand, or cannot run in safe mode. Connections that are already open stay open.') . '</p></div>');
// The stored Mode, not a refused save's: the rules follow what is stored. Group Policies apply while DNSBL is on
$pfb_zta_status = pfb_zta_status((string) PfbConfig::read('dns/pfb_zta_mode'), pfb_dns_core_status(),
    PfbConfig::read('dnsbl/pfb_dnsbl') === PfbToggle::On ? pfb_core_policy_clients_settings()['policies'] : []);
if ($pfb_zta_status !== '') {
	$section->addInput(new Form_StaticText(gettext('Status'), "<span id=\"pfb_zta_status\">{$pfb_zta_status}</span>"));
}
$section->addInput(new Form_Select(
	'pfb_zta_interfaces',
	gettext('Protected interfaces'),
	$pconfig['pfb_zta_interfaces'],
	$options_zta_interfaces,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_zta_interfaces) ?: '1')
  ->setAttribute('aria-label', gettext('Protected interfaces'))
  ->setHelp(gettext('The interfaces your clients are on. At least one is required unless <strong>Mode</strong> is <strong>Disabled</strong>. The modes of Group Policies work on these interfaces too.'));
$section->addInput(new Form_Select(
	'pfb_zta_exempt',
	gettext('Exempt destinations'),
	$pconfig['pfb_zta_exempt'],
	$options_zta_exempt
))->setAttribute('aria-label', gettext('Exempt destinations'))
  ->setHelp(gettext('Connections to the addresses in this Host or Network alias never count as denied. Default: <strong>None</strong>.'));
$form->add($section);

// issue #5728
$section = new Form_Section('Advanced Settings', 'dns_advanced', COLLAPSIBLE|SEC_CLOSED);
$section->addInput(new Form_StaticText(
	gettext('Limits'),
	gettext('How much <strong>pfB-DNS</strong> serves at the same time. The defaults suit most networks.')
		. '<p><span class="text-danger"><strong>Warning:</strong></span> ' . gettext('One raised limit can let clients make <strong>pfB-DNS</strong> use several GB of memory, and nothing caps the total.') . '</p>'
		. '<div class="infoblock"><p>' . gettext('Raise a limit when a busy network reaches it.') . '</p>'
		. '<p>' . gettext('On a firewall with little memory, lower <strong>DoH connections</strong>, <strong>DoQ connections</strong> and <strong>Queries at once per connection</strong> first: DoH and DoQ queries that wait use the most memory.') . '</p>'
		. '<p>' . gettext('Changing a limit restarts <strong>pfB-DNS</strong>, which closes its open connections.') . '</p></div>'
));
foreach (pfb_dns_limits() as $pfb_dns_field => $pfb_dns_limit) {
	$section->addInput(new Form_Input(
		$pfb_dns_field,
		$pfb_dns_limit['label'],
		'number',
		$pconfig[$pfb_dns_field],
		['min' => $pfb_dns_limit['min'], 'max' => $pfb_dns_limit['max']]
	))->setHelp($pfb_dns_limit['help'] . ' ' . sprintf(gettext('Default: <code>%1$s</code>. Range: %2$d&ndash;%3$d.'),
		pfb_cfg_registry()["dns/{$pfb_dns_field}"]['default'], $pfb_dns_limit['min'], $pfb_dns_limit['max']));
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

	function showHost(group) {
		const transport = field(group, 'transport').val();
		const host = field(group, 'host');
		let dash = host.siblings('.pfb-dns-host-none');
		if (!dash.length) {
			dash = $('<p class="form-control-static text-muted pfb-dns-host-none hidden-xs" aria-hidden="true">—</p>').insertAfter(host);
		}
		host.toggleClass('hidden', transport === 'normal').attr('placeholder', transport === 'auto' || transport === 'doh'
		    ? 'dns.quad9.net or host:port' : 'dns.quad9.net');
		dash.toggleClass('hidden', transport !== 'normal');
		field(group, 'address').attr('placeholder', transport === 'normal' ? '9.9.9.9' : '9.9.9.9 (optional)');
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
		if (!data.host.trim() && !data.address.trim() && !data.descr.trim()) {
			clear(group);
			return;
		}
		abortPending(group);
		const out = result(group).attr('aria-busy', 'true');
		out.children('.pfb-dns-row-failed').remove();
		if (out.children().length) {
			out.children().css('opacity', 0.55);	// the previous result stays where it is, dimmed: the row does not move
		} else {
			out.append('<p class="pfb-dns-row-busy text-muted"><i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> Checking…</p>');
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
				    .text('The server could not be checked: the firewall did not answer.'));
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
			['transport', 'host', 'address', 'descr'].forEach(function(name) {
				field(this, name).attr('aria-label', 'Server ' + n + ' ' + {transport: 'transport', host: 'hostname', address: 'IP address',
				    descr: 'description'}[name]);
			}, this);
			$(this).find('[id^="deleterow"]').attr('aria-label', 'Delete server ' + n);
		});
	}

	$(document).on('change', 'select[id^="pfb_dns_server_transport-"]', function() {
		const group = rowOf(this);
		showHost(group);
		if ($(this).val() === 'normal') {
			field(group, 'host').val('');	// a Normal server is its IP Address alone
			clear(group);	// an encrypted result says nothing of the Normal server
		}
		schedule(this);
	});
	$(document).on('input', 'input[id^="pfb_dns_server_host-"], input[id^="pfb_dns_server_address-"], input[id^="pfb_dns_server_descr-"]', function() {
		schedule(this);
	});
	$('select[id^="pfb_dns_server_transport-"]').each(function() {
		showHost(rowOf(this));
		result(rowOf(this));
	});
	$('#addrow').on('click', function() {	// after pfSense's add_row, which cloned the last row, its result and error included
		const added = $('.repeatable').last();
		added.removeClass('has-error').children('.pfb-dns-row-check').empty().attr('aria-busy', 'false');
		showHost(added[0]);
		relabel();
	});
	$(document).on('click', '[id^="deleterow"]', function() {
		setTimeout(relabel, 0);	// once pfSense's delete_row removed the row
	});
});
</script>
