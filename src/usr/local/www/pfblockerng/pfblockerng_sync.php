<?php
/*
 * pfblockerng_sync.php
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

$pfb['sconfig'] = PfbConfig::readSection('installedpackages/pfblockerngsync/config/0');

$pconfig = array();
$pconfig['varsynconchanges']	= ($pfb['sconfig']['varsynconchanges'] ?? '') ?: '';
$pconfig['varsynctimeout']	= ($pfb['sconfig']['varsynctimeout'] ?? 150) ?: 150;
// issue #3452: the registry owns the default; the page stores one of the three scope tokens.
$pconfig['syncscope']	= PfbConfig::read('sync/syncscope');

// Select field options
$options_varsynconchanges	= [ 'disabled' => 'Do not sync this package configuration', 'auto' => 'Sync to configured system backup server', 'manual' => 'Sync to host(s) defined below' ];
$options_syncscope		= [ 'policy' => 'Policy and lists (local settings stay local)', 'all' => 'All settings (legacy)', 'lists' => 'Lists and global settings only (legacy)' ];

// $input_errors is read unconditionally in the render section below, so it must be
// defined on every request path. Initialise it once.
$input_errors = array();

// Saving the targets and scope needs core's HA Sync privilege, as pfSense requires for its own XMLRPC
// sync targets. isAllowedPage() honours admin and page-all (see pfblockerng_software.php).
$pfb_sync_may_save = isAllowedPage('system_hasync.php');

// The page never shows a stored password, so a blank one keeps the password stored for the same
// protocol, host, port and username. Each stored password goes to one row only: every row first
// claims the stored row it came from ($origin; a typed row too, so its old password goes nowhere),
// then a remaining blank row takes an unclaimed stored row for its target. Returns blank row => kept password.
$pfb_sync_kept_passwords = static function (array $rows, array $stored, array $typed, array $origin): array {
	$same_target = static function ($a, $b): bool {
		if (!is_array($a) || !is_array($b)) {
			return FALSE;
		}
		foreach (array('varsyncprotocol', 'varsyncipaddress', 'varsyncport', 'varsyncusername') as $s_field) {
			if ((string) ($a[$s_field] ?? '') !== (string) ($b[$s_field] ?? '')) {
				return FALSE;
			}
		}
		return TRUE;
	};
	$claimed = array();
	foreach ($rows as $r_idx => $row) {
		$s_idx = $origin[$r_idx] ?? $r_idx;
		if (isset($stored[$s_idx]) && !in_array($s_idx, $claimed, TRUE) && $same_target($stored[$s_idx], $row)) {
			$claimed[$r_idx] = $s_idx;
		}
	}
	$kept = array();
	foreach (array_diff_key($rows, $typed) as $r_idx => $row) {
		if (!isset($claimed[$r_idx])) {
			foreach ($stored as $s_idx => $s_row) {
				if (!in_array($s_idx, $claimed, TRUE) && $same_target($s_row, $row)) {
					$claimed[$r_idx] = $s_idx;
					break;
				}
			}
		}
		$kept[$r_idx] = isset($claimed[$r_idx]) ? (string) ($stored[$claimed[$r_idx]]['varsyncpassword'] ?? '') : '';
	}
	return $kept;
};
// The stored rows as config.xml holds them; the passwords typed in this request by row (a refused
// Save shows those back, so fixing another field and saving again stores them); and the stored row
// each posted row came from, since pfSense renumbers the rows when one is deleted ('' for a new row).
$pfb_sync_stored_rows = $pfb['sconfig']['row'] ?? array();
$pfb_sync_typed_password = array();
$pfb_sync_row_origin = array();

// Validate input fields and save
if ($_POST) {
	if (!$pfb_sync_may_save) {
		$input_errors[] = gettext('Saving the Sync settings requires the System: High Availability Sync privilege.');
	}
	elseif (isset($_POST['save'])) {

		// Validate varsynctimeout. Default 150 and max at 5000
		$_POST['varsynctimeout'] = min(5000, pfb_filter($_POST['varsynctimeout'], PFB_FILTER_NUM, 'Sync', 150));

		// Validate Select field options
		$select_options = array(	'varsynconchanges'	=> ''
						);

		foreach ($select_options as $s_option => $s_default) {
			if (is_array($_POST[$s_option])) {
				$_POST[$s_option] = $s_default;
			}
			elseif (!array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
				$_POST[$s_option] = $s_default;
			}
		}

		// The scope is a closed vocabulary: anything else is an input error, never normalized.
		if (!is_string($_POST['syncscope'] ?? NULL) || !array_key_exists($_POST['syncscope'], $options_syncscope)) {
			$input_errors[] = gettext('The Sync scope is invalid.');
		}

		$rowhelper_exist = array();
		foreach ($_POST as $key => $value) {

			// Parse 'rowhelper' fields and save new values. Each is posted as <field>-<row>, and the
			// row number becomes a config path segment, so take only a known field and a decimal row.
			if (preg_match('/^(varsyncdestinenable|varsyncprotocol|varsyncipaddress|varsyncport|varsyncusername|varsyncpassword|varsyncstoredrow)-(0|[1-9][0-9]*)$/D', (string) $key, $k_match) === 1) {
				$k_field = array($k_match[1], $k_match[2]);
				if (in_array($k_field[0], array('varsyncipaddress', 'varsyncusername'), TRUE)) {
					$value = pfb_sanitize_text((string) $value);
				}

				// Collect all rowhelper keys
				$rowhelper_exist[$k_field[1]] = '';

				switch ($k_field[0]) {
					case 'varsyncstoredrow':
						// Not a target setting: only steers which stored password a blank row keeps.
						$pfb_sync_row_origin[$k_field[1]] = (preg_match('/^(0|[1-9][0-9]*)$/D', (string) $value) === 1) ? (int) $value : '';
						continue 2;
					case 'varsyncusername':
						// Validate Username field
						if (preg_match("/[^a-zA-Z0-9\._-]/", $value)) {
							$input_errors[] = gettext('The username contains invalid characters.');
						}
						if (strlen($value) > 16) {
							$input_errors[] = gettext('The username is longer than 16 characters.');
						}
						break;
					case 'varsyncpassword':
						// The login of another firewall: stored as typed (an escaped & fails its login), except
						// that whitespace and control characters at either end are stripped first. Then refused, not altered: \p{C} or
						// non-UTF-8, and what pfSense 2.8's htmlentities() writer turns into an entity its
						// parser rejects (&nbsp;). A password stripped to nothing counts as blank.
						$value = pfb_sync_filter_password((string) $value);
						if ($value === '') {
							continue 2;	// blank: resolved when the Save is accepted
						}
						if (preg_match('/^\P{C}*$/Du', $value) !== 1 ||
						    htmlentities($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401, 'UTF-8') !== htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401, 'UTF-8')) {
							$input_errors[] = gettext('The password contains a character some pfSense versions cannot store in config.xml (such as a control character, é or a no-break space), or is not valid UTF-8.');
							continue 2;
						}
						$pfb_sync_typed_password[$k_field[1]] = $value;
						break;
					case 'varsyncipaddress':
						// issue #6001: store a bare IPv6 address, one bracket pair removed. The whole-value
						// pattern stands beside is_ipaddrv6() because that helper accepts loose text such as "2001:db8::+1" and "fe80::1 %em0".
						if (($_POST['varsynconchanges'] !== 'manual') && ($value === '')) {	// only the manual mode uses the targets
							break;	// stored blank: the row may hold another target's host, as Delete renumbers the form
						}
						$target = preg_replace('/^\[(.+)\]$/D', '$1', $value);
						$value = (is_ipaddrv6($target) && preg_match('/^[0-9A-Fa-f:.]+(%[A-Za-z0-9_.-]+)?$/D', $target) === 1)
							? $target
							: pfb_filter($value, PFB_FILTER_HOSTNAME, 'Sync');
						if (empty($value)) {
							$input_errors[] = gettext('The Target IP Address is invalid.');
						}
						break;
					case 'varsyncprotocol':
						// Validate Protocol
						if (!in_array($value, array('http', 'https'))) {
							$input_errors[] = gettext('The Protocol is invalid.');
						}
						break;
					case 'varsyncport':
						// Validate Port
						if (!is_port($value)) {
							$input_errors[] = gettext('The Port is invalid.');
						}
						break;
					default:
						continue 2;
				}
				$pfb['sconfig']['row'][$k_field[1]][$k_field[0]] = $value;
				// foreign structure: pfblockerngsync/config/0/row is a dynamic XMLRPC row blob, not in registry
				config_set_path("installedpackages/pfblockerngsync/config/0/row/{$k_field[1]}/{$k_field[0]}", $pfb['sconfig']['row'][$k_field[1]][$k_field[0]]);

			}
		}

		// Per-target enable checkbox: an unchecked box sends no POST field, so the
		// in-loop switch cannot persist it. Resolve it for every touched row after
		// the loop -- 'on' when posted, '' otherwise (pfSense's Add button blanks the
		// value of the box it copies, issue #6344) -- so a new or re-enabled
		// target stores 'on' (the XMLRPC engine gates on $sh['varsyncdestinenable'])
		// and a new or cleared disabled target stores the canonical '' (not absent).
		foreach (array_keys($rowhelper_exist) as $r_idx) {
			$enabled = isset($_POST["varsyncdestinenable-{$r_idx}"]) ? 'on' : '';
			$pfb['sconfig']['row'][$r_idx]['varsyncdestinenable'] = $enabled;
			// foreign structure: pfblockerngsync/config/0/row is a dynamic XMLRPC row blob, not in registry
			config_set_path("installedpackages/pfblockerngsync/config/0/row/{$r_idx}/varsyncdestinenable", $enabled);
		}

		// Remove all undefined rowhelpers
		foreach ($pfb['sconfig']['row'] as $r_key => $row) {
			if (!isset($rowhelper_exist[$r_key])) {
				unset($pfb['sconfig']['row'][$r_key]);
				// foreign structure: pfblockerngsync/config/0/row is a dynamic XMLRPC row blob, not in registry
				config_del_path("installedpackages/pfblockerngsync/config/0/row/{$r_key}");
			}
		}

		if (!$input_errors) {

			foreach ($pfb_sync_kept_passwords($pfb['sconfig']['row'] ?? array(), $pfb_sync_stored_rows, $pfb_sync_typed_password, $pfb_sync_row_origin) as $r_idx => $password) {
				$pfb['sconfig']['row'][$r_idx]['varsyncpassword'] = $password;
			}
			$pfb['sconfig']['varsynconchanges']	= $_POST['varsynconchanges']						?: '';
			$pfb['sconfig']['varsynctimeout']	= $_POST['varsynctimeout']						?: '';
			$pfb['sconfig']['syncscope']		= $_POST['syncscope'];
			unset($pfb['sconfig']['syncinterfaces']);

			try {
				PfbConfig::writeSection('installedpackages/pfblockerngsync/config/0', $pfb['sconfig']);
			} catch (InvalidArgumentException $e) {
				$input_errors[] = gettext('Invalid value submitted; settings were not saved.');
			}
		}

		if (!$input_errors) {
			if (pfb_dns_config_write_failed(write_config('[pfBlockerNG] save XMLRPC sync settings'))) {
				$input_errors[] = gettext('Sync: the configuration could not be written, so these settings were not saved. Save again in a moment.');
				$pconfig = array_intersect_key($_POST, $pconfig);	// show what was typed; the rows are in $pfb['sconfig']
			}
		}

		if (!$input_errors) {
			// Saving the Sync page is the deliberate role flip: this node may send its policy again (#3452).
			pfb_sync_receive_accepted_clear($pfb['dbdir']);
			header('Location: /pfblockerng/pfblockerng_sync.php');
			exit;
		}
	}
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('Sync'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

// Define default Alerts Tab href link (Top row)
$get_req = pfb_alerts_default_page();

$tab_array	= array();
$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_general.php');
$tab_array[]	= array(gettext('IP'),		FALSE,	'/pfblockerng/pfblockerng_ip.php');
$tab_array[]	= array(gettext('DNS'),		FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
$tab_array[]	= array(gettext('Update'),	FALSE,	'/pfblockerng/pfblockerng_update.php');
$tab_array[]	= array(gettext('Reports'),	FALSE,	"/pfblockerng/pfblockerng_alerts.php{$get_req}");
$tab_array[]	= array(gettext('Feeds'),	FALSE,	'/pfblockerng/pfblockerng_feeds.php');
$tab_array[]	= array(gettext('Logs'),	FALSE,	'/pfblockerng/pfblockerng_log.php');
$tab_array[]	= array(gettext('Sync'),	TRUE,	'/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

// A viewer refused core's HA Sync privilege can open this page but not save it; say so before a
// Save is refused, and name the privilege an administrator grants to restore it.
if (!$pfb_sync_may_save) {
	print_info_box(gettext('<p><strong>These settings cannot be saved with your current privileges.</strong></p>'
		. '<p>Saving the Sync page requires the <strong>WebCfg - System: High Availability Sync</strong> privilege. An administrator can grant it under <strong>System &gt; User Manager</strong>.</p>'), 'warning');
}

// foreign key: hasync/synchronizerules is a pfSense core key, not in registry
if (pfblockerng_sync_dnsblip_mismatch($pconfig['syncscope'], $pconfig['varsynconchanges'], PfbConfig::read('gen/enable_cb'),
	PfbConfig::read('dnsbl/pfb_dnsbl'), PfbConfig::read('dnsbl/action'), config_get_path('hasync/synchronizerules'))) {
	print_info_box(gettext('<p><strong>DNSBL IP rules may be skipped on the High Availability peer.</strong></p>'
		. '<p><strong>System &gt; High Availability Sync</strong> copies firewall rules, but <strong>Lists and global settings only (legacy)</strong> omits the DNSBL settings needed for the <code>pfB_DNSBLIP_v4</code> and <code>pfB_DNSBLIP_v6</code> aliases.</p>'
		. '<ul>'
		. '<li>Enable matching DNSBL IP settings on both nodes, or choose a scope that copies those settings.</li>'
		. '<li>If the peer still reports <code>DNSBL disabled</code>, re-select its <strong>IPv4 VIP</strong> or <strong>IPv6 VIP</strong> under <strong>DNSBL Virtual IP</strong> and save; a re-created VIP can leave a stale selection.</li>'
		. '</ul>'), 'warning');
}

$form = new Form('Save XMLRPC sync settings');

$section = new Form_Section('XMLRPC Sync Settings');
$section->addInput(new Form_StaticText(
	'Links',
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">Firewall Aliases</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">Firewall Rules</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">Firewall Logs</a></small>'
));

$section->addInput(new Form_Select(
	'varsynconchanges',
	'Enable Sync',
	$pconfig['varsynconchanges'],
	$options_varsynconchanges
))->setHelp('Push this firewall\'s pfBlockerNG configuration to other firewalls.'
		. '<ul>'
		. '<li><strong>Sync to configured system backup server</strong>: use the peer under <strong>System &gt; High Availability Sync</strong>; ignore <strong>XMLRPC Replication Targets</strong> below.</li>'
		. '<li><strong>Sync to host(s) defined below</strong>: use <strong>XMLRPC Replication Targets</strong> below.</li>'
		. '</ul>'
		. '<p><span class="text-danger"><strong>Warning:</strong></span> Replicate from A to B or C, not back to A; two-way replication creates a loop.</p>');

$section->addInput(new Form_Input(
	'varsynctimeout',
	'XMLRPC Timeout',
	'number',
	$pconfig['varsynctimeout'],
	[ 'min' => 0, 'max' => 5000, 'step' => 50, 'placeholder' => 'Enter timeout in seconds' ]
))->setHelp('Timeout for each replication request. Default: <strong>150 seconds</strong>; blank or <code>0</code> uses the default.');

$section->addInput(new Form_Select(
	'syncscope',
	'Sync Scope',
	$pconfig['syncscope'],
	$options_syncscope
))->setHelp('<ul>'
		. '<li><strong>Policy and lists (local settings stay local)</strong>: copies filtering policy and Resolver VIP policy, including <strong>VIP-only mode</strong>. Node-local interfaces, transport ports, gateways, certificates and credentials stay local.</li>'
		. '<li><strong>All settings (legacy)</strong>: also copies General, IP and DNSBL settings, GeoIP, Reputation, DNSBL Category, SafeSearch, hook entries and shared encrypted-transport/DDR settings.</li>'
		. '<li><strong>Lists and global settings only (legacy)</strong>: copies lists and global settings without General, IP, DNSBL, pfB-DNS or Resolver VIP settings.</li>'
		. '</ul><p>The following pfB-DNS settings stay on each firewall in every scope:</p><ul>'
		. '<li>The <strong>pfB-DNS</strong> enable switch and saved Resolver settings.</li>'
		. '<li><strong>DNS Name</strong> and <strong>SSL/TLS Certificate</strong>.</li>'
		. '<li>Transport interface selections and <strong>Advertise DoH on port 443</strong>.</li>'
		. '<li><strong>Automatic VIP interface</strong> and local ownership records.</li>'
		. '</ul><p>Received shared settings apply at the receiver\'s next update, or with <strong>Run Now</strong> on <strong>Update</strong>.</p>'
		. '<p>Set the sender\'s DoT choices first: absent DoT fields clear the receiver\'s stored choices. When DNS Resolver sync is enabled, enable pfB-DNS on the secondary first and disable it there first too.</p>'
		. '<p>Hook entries are copied only with <strong>All settings (legacy)</strong>; script files and Sync settings are not copied. Automatic HA sync carries only the Sync mode marker.</p>'
		. '<p><strong>Note:</strong> If <strong>System &gt; High Availability Sync</strong> also copies firewall rules, enable matching DNSBL IP settings on both nodes. Otherwise the peer skips <code>pfB_DNSBLIP_v4</code> and <code>pfB_DNSBLIP_v6</code> rules as "Unresolvable alias".</p>');
$form->add($section);

$section = new Form_Section('XMLRPC Replication Targets');
$section->addInput(new Form_StaticText(
	'Notes',
	'<small>'
	. 'For each target, match the protocol, IP/hostname and port of the remote firewall\'s '
	. 'webConfigurator &mdash; the protocol (http or https) must match the remote, or the sync will fail.<br />'
	. 'Using a dedicated user in the <code>admins</code> group on the target (rather than the primary admin '
	. 'account) is recommended, so the primary account is not exposed for syncing.<br />'
	. 'Stored passwords are not shown. Leave a password blank to keep the one stored for the same protocol, '
	. 'IP/hostname, port and username. Spaces at the start and end of a typed password are removed.'
	. '</small>'
));
$rowdata = $pfb['sconfig']['row'] ?? null;

// Add empty row placeholder if no rows defined
if (empty($rowdata)) {
	$rowdata = array();
	$rowdata = array ( array(	'varsyncdestinenable'	=> '',
					'varsyncprotocol'	=> 'https',
					'varsyncipaddress'	=> '',
					'varsyncport'		=> '443',
					'varsyncusername'	=> 'admin',
					'varsyncpassword'	=> ''));
}

$numrows	= count($rowdata) -1;
$rowcounter	= 0;

foreach ($rowdata as $r_id => $row) {

	$target = 'Target #' . ($r_id + 1);

	$group = new Form_Group($target);
	$group->addClass('repeatable');
	$group->add(new Form_Checkbox(
		'varsyncdestinenable-' . $r_id,
		NULL,
		NULL,
		isset($row['varsyncdestinenable']) && pfb_cfg_toggle_read($row['varsyncdestinenable']) === PfbToggle::On,
		'on'
	))->setHelp(($numrows == $rowcounter) ? 'Enable' : NULL)
	  ->setWidth(1);

	$group->add(new Form_Select(
		'varsyncprotocol-' . $r_id,
		NULL,
		$row['varsyncprotocol'],
		[ 'http' => 'http', 'https' => 'https' ]
	))->setHelp(($numrows == $rowcounter) ? 'Protocol' : NULL)
	  ->setAttribute('size', 1)
	  ->setAttribute('style', 'width: auto')
	  ->setWidth(1);

	$group->add(new Form_Input(
		'varsyncipaddress-' . $r_id,
		NULL,
		'text',
		htmlspecialchars($row['varsyncipaddress']),
		[ 'placeholder' => 'Target IP/Hostname' ]
	))->setHelp(($numrows == $rowcounter) ? 'Target IP/Hostname' : NULL)
	  ->setWidth(2);

	$group->add(new Form_Input(
		'varsyncport-' . $r_id,
		NULL,
		'number',
		$row['varsyncport'],
		[ 'min' => 1, 'max' => 65535, 'placeholder' => 'Port' ]
	))->setHelp(($numrows == $rowcounter) ? 'Target Port' : NULL)
	  ->setWidth(1);

	$group->add(new Form_Input(
		'varsyncusername-' . $r_id,
		NULL,
		'text',
		htmlspecialchars($row['varsyncusername']),
		[ 'placeholder' => 'Target username' ]
	))->setHelp(($numrows == $rowcounter) ? 'Target Username (admin)' : NULL)
	  ->setWidth(2);

	$group->add(new Form_Input(
		'varsyncpassword-' . $r_id,
		NULL,
		'password',
		$pfb_sync_typed_password[$r_id] ?? '',
		[ 'placeholder' => 'Blank keeps any stored password' ]
	))->setHelp(($numrows == $rowcounter) ? 'Target Password' : NULL)
	  ->setAttribute('autocomplete', 'new-password')
	  ->setWidth(2);

	// The stored row this row came from (see $pfb_sync_row_origin). Width 0 keeps it out of the
	// row's columns; pfSense's Add button clears it in a new row.
	$group->add(new class('varsyncstoredrow-' . $r_id, NULL, 'hidden', (string) ($pfb_sync_row_origin[$r_id] ?? (isset($pfb_sync_stored_rows[$r_id]) ? $r_id : ''))) extends Form_Input {
		public function getWidth() {
			return 0;
		}
	});

	$group->add(new Form_Button(
		'deleterow' . $rowcounter,
		'Delete',
		null,
		'fa-solid fa-trash-can'
	))->removeClass('btn-primary')->addClass('btn-warning btn-xs');

	$rowcounter++;
	$section->add($group);
}

$btnadd = new Form_Button(
	'addrow',
	'Add',
	NULL,
	'fa-solid fa-plus'
);
$btnadd->removeClass('btn-primary')
	->addClass('btn-success btn-xs')
	->setAttribute('title', 'Add a replication target');

$group = new Form_Group(NULL);
$group->add(new Form_StaticText(
	NULL,
	$btnadd
));
$section->add($group);

$form->add($section);
print ($form);
print pfb_sync_receiver_panel(pfb_sync_receive_state_read($pfb['dbdir']), pfb_sync_receive_drift($pfb['dbdir']), pfb_sync_findings_read($pfb['dbdir']), pfb_sync_copied_read($pfb['dbdir']));
print pfb_sync_sender_panel(pfb_sync_send_state_read($pfb['dbdir']));
print_callout('<p><strong>Sync to configured system backup server</strong> sends with configuration changes. <strong>Sync to host(s) defined below</strong> sends after each update.</p>');

include('foot.inc');
?>
