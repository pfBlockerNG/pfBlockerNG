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
$options_syncscope		= [ PFB_SYNC_POLICY => 'Policy and lists (local settings stay local)', 'all' => 'All settings (legacy)', 'lists' => 'Lists and global settings only (legacy)' ];

// $input_errors is read unconditionally in the render section below, so it must be
// defined on every request path. Initialise it once.
$input_errors = array();

// Saving the targets and scope needs core's HA Sync privilege, as pfSense requires for its own XMLRPC
// sync targets. isAllowedPage() honours admin and page-all (see pfblockerng_software.php).
$pfb_sync_may_save = isAllowedPage('system_hasync.php');

// The stored row that each posted row was shown from: Delete renumbers the rows of the form.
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

		// A refused save shows the form as it was posted.
		$pconfig['varsynconchanges']	= $_POST['varsynconchanges'];
		$pconfig['varsynctimeout']	= $_POST['varsynctimeout'];

		// The scope is a closed vocabulary: anything else is an input error, never normalized.
		if (!is_string($_POST['syncscope'] ?? NULL) || !array_key_exists($_POST['syncscope'], $options_syncscope)) {
			$input_errors[] = gettext('The Sync scope is invalid.');
		} else {
			$pconfig['syncscope'] = $_POST['syncscope'];
		}

		$stored_rows = ($pfb['sconfig']['row'] ?? '') ?: array();
		$typed_passwords = array();
		$rowhelper_exist = array();
		foreach ($_POST as $key => $value) {

			// Parse 'rowhelper' fields and save new values. The row number becomes part of a config path.
			if (preg_match('/^(varsync(?:destinenable|protocol|ipaddress|port|username|password|storedrow))-(0|[1-9][0-9]*)$/D', (string) $key, $k_match) === 1) {
				$k_field = array($k_match[1], $k_match[2]);
				if (in_array($k_field[0], array('varsyncipaddress', 'varsyncusername'), TRUE)) {
					$value = pfb_sanitize_text((string) $value);
				}

				// Collect all rowhelper keys
				$rowhelper_exist[$k_field[1]] = '';

				switch ($k_field[0]) {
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
						$value = pfb_sync_filter_password((string) $value);
						// pfSense 2.8 writes config.xml with htmlentities(), and cannot read back an entity that is not of XML, such as &nbsp;.
						if (preg_match('/^\P{C}*$/Du', $value) !== 1 || htmlentities($value) !== htmlspecialchars($value)) {
							$input_errors[] = sprintf(gettext('Target #%d: the password contains a character that cannot be stored, such as a tab, a no-break space or an accented letter.'), $k_field[1] + 1);
						} elseif ($value !== '') {
							$typed_passwords[$k_field[1]] = $value;
						}
						continue 2;
					case 'varsyncstoredrow':
						$pfb_sync_row_origin[$k_field[1]] = (string) $value;
						continue 2;
					case 'varsyncipaddress':
						// Validate IP Address/Hostname
						if (($_POST['varsynconchanges'] == 'auto') && (mb_strlen(strval($value)) < 1)) {
							break;	// stored blank: the row may hold another target's host, as Delete renumbers the form
						}
						$value = pfb_filter($value, PFB_FILTER_HOSTNAME, 'Sync');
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
			}
		}

		// Per-target enable checkbox: an unchecked box sends no POST field, so the
		// in-loop switch cannot persist it. Resolve it for every touched row after
		// the loop -- 'on' when checked, '' otherwise -- so a new or re-enabled
		// target stores 'on' (the XMLRPC engine gates on $sh['varsyncdestinenable'])
		// and a new or cleared disabled target stores the canonical '' (not absent).
		foreach (array_keys($rowhelper_exist) as $r_idx) {
			$enabled = ((($_POST["varsyncdestinenable-{$r_idx}"] ?? '') == 'on') ? 'on' : '');
			$pfb['sconfig']['row'][$r_idx]['varsyncdestinenable'] = $enabled;
			// Also after the loop: a blank password is kept by the row's posted protocol, host, port and user name.
			$pfb['sconfig']['row'][$r_idx]['varsyncpassword'] = $typed_passwords[$r_idx]
				?? pfb_sync_kept_password($pfb['sconfig']['row'][$r_idx], $stored_rows, $pfb_sync_row_origin[$r_idx] ?? (string) $r_idx);
		}

		// Remove all undefined rowhelpers
		foreach ($pfb['sconfig']['row'] as $r_key => $row) {
			if (!isset($rowhelper_exist[$r_key])) {
				unset($pfb['sconfig']['row'][$r_key]);
			}
		}

		if (!$input_errors) {

			$pfb['sconfig']['varsynconchanges']	= $_POST['varsynconchanges']						?: '';
			$pfb['sconfig']['varsynctimeout']	= $_POST['varsynctimeout']						?: '';
			$pfb['sconfig']['syncscope']		= $_POST['syncscope'];
			unset($pfb['sconfig']['syncinterfaces']);

			PfbConfig::writeSection('installedpackages/pfblockerngsync/config/0', $pfb['sconfig']);
			if (pfb_dns_config_write_failed(write_config('[pfBlockerNG] save XMLRPC sync settings'))) {
				$input_errors[] = gettext('Sync: the configuration could not be written, so these settings were not saved. Save again in a moment.');
			}
		}
		if (!$input_errors) {
			// Saving the Sync page is the deliberate role flip: this node may send its policy again (#3452).
			pfb_sync_receive_accepted_clear($pfb['outpostdir']);
			header('Location: /pfblockerng/pfblockerng_sync.php');
			exit;
		} elseif ($typed_passwords) {
			$targets = implode(', ', array_map(static fn($r_idx): string => 'Target #' . ($r_idx + 1), array_keys($typed_passwords)));
			$input_errors[] = sprintf(gettext('Type the password again for %s. This page never shows a password.'), $targets);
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
$tab_array[]	= array(gettext('Diagnostics'),	FALSE,	'/pfblockerng/pfblockerng_diagnostics.php');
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
	PfbConfig::read('dnsbl/pfb_dnsbl'), PfbConfig::read('dnsbl/action'), config_get_path('hasync/synchronizerules'), PfbConfig::read('dns/pfb_dns'))) {
	print_info_box(gettext('<p><strong>DNSBL IP rules may be skipped on the High Availability peer.</strong></p>'
		. '<p><strong>System &gt; High Availability Sync</strong> copies firewall rules, but <strong>Lists and global settings only (legacy)</strong> omits the DNSBL settings needed for the <code>pfB_DNSBLIP_v4</code> and <code>pfB_DNSBLIP_v6</code> aliases.</p>'
		. '<ul>'
		. '<li>Enable matching DNSBL IP settings on both nodes, or choose a scope that copies those settings.</li>'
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
))->setHelp('Which settings are copied to the other firewalls. Default: <strong>Policy and lists (local settings stay local)</strong>.<p><span class="text-danger"><strong>Warning:</strong></span> With <strong>All settings (legacy)</strong>, set the sender\'s DoT choices first: DoT fields it does not have clear the receiver\'s.</p>'
		. '<div class="infoblock"><p>Every scope copies:</p>'
		. '<ul>'
		. '<li>The IP lists, the DNSBL groups and the <strong>Feeds</strong> choices.</li>'
		. '<li><strong>GeoIP</strong> and <strong>Reputation</strong>.</li>'
		. '<li><strong>DNSBL Category</strong> and <strong>DNSBL SafeSearch</strong>.</li>'
		. '</ul>'
		. '<p>Each scope also copies:</p>'
		. '<ul>'
		. '<li><strong>Policy and lists (local settings stay local)</strong>: the filtering policy in the <strong>General</strong>, <strong>IP</strong>, <strong>DNSBL</strong> and <strong>CrowdSec</strong> settings, the <strong>pfB-DNS</strong> switch (DNSBL runs only through it) and the Resolver VIP policy, including <strong>VIP-only mode</strong>. Interfaces, transport ports, gateways, certificates and credentials stay local.</li>'
		. '<li><strong>All settings (legacy)</strong>: what <strong>Lists and global settings only (legacy)</strong> copies, all <strong>General</strong>, <strong>IP</strong> and <strong>DNSBL</strong> settings, the hook entries without their script files, and the shared encrypted DNS and DDR settings. The <strong>pfB-DNS</strong> switch is copied only with <strong>Sync to configured system backup server</strong>, not to <strong>XMLRPC Replication Targets</strong>.</li>'
		. '<li><strong>Lists and global settings only (legacy)</strong>: the display settings of <strong>Alerts</strong> and the dashboard widget. Over <strong>Sync to configured system backup server</strong>, each firewall keeps its own IP groups with the action <strong>Exempt</strong> and its own DNSBL groups <code>User_DNSBL_Whitelist</code>, <code>User_TLD_Blacklist</code> and <code>User_Regex_Blacklist</code>. One of these is replaced like every other group when its group or its Custom Source has another name, or when the action of its Custom Source was changed. <strong>XMLRPC Replication Targets</strong> get those of the sender instead.</li>'
		. '</ul>'
		. '<p>These stay on each firewall in every scope:</p>'
		. '<ul>'
		. '<li><strong>DNS Name</strong> and <strong>SSL/TLS Certificate</strong>.</li>'
		. '<li>Transport interface selections and <strong>Advertise DoH on port 443</strong>.</li>'
		. '<li><strong>Automatic VIP interface</strong> and the <strong>Forwarding</strong> and <strong>Advanced Settings</strong> of <strong>DNS &gt; General</strong>.</li>'
		. '<li>Hook script files and the <strong>Sync</strong> settings. Automatic HA sync copies only the Sync mode.</li>'
		. '</ul>'
		. '<p>When the receiver applies the changes:</p>'
		. '<ul>'
		. '<li><strong>Policy and lists (local settings stay local)</strong>: <strong>pfB-DNS</strong> settings at once; DNSBL and the DNS redirect rules in the Update it then starts.</li>'
		. '<li>The legacy scopes: <strong>pfB-DNS</strong> settings within 15 minutes; everything an Update builds at its next Update or <strong>Run Now</strong> on <strong>Update</strong>.</li>'
		. '</ul>'
		. '<p><strong>Note:</strong> If <strong>System &gt; High Availability Sync</strong> also copies firewall rules, enable matching <strong>DNSBL IP</strong> settings on both nodes. Otherwise the peer skips the <code>pfB_DNSBLIP_v4</code> and <code>pfB_DNSBLIP_v6</code> rules as "Unresolvable alias".</p></div>');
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
	. 'IP/hostname, port and username.'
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
		'',
		[ 'placeholder' => 'Blank keeps any stored password', 'autocomplete' => 'new-password' ]
	))->setHelp(($numrows == $rowcounter) ? 'Target Password' : NULL)
	  ->setWidth(2);

	// Form_Input::setWidth() refuses 0, and without a width a hidden field takes a column of the row. In a <div> of its own, as Delete
	// looks for a field's help text in the <div> around it.
	$group->add(new class('varsyncstoredrow-' . $r_id, NULL, 'hidden', $pfb_sync_row_origin[$r_id] ?? (string) $r_id) extends Form_Input {
		public function getWidth() {
			return 0;
		}
	})->column->addClass('hidden');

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
print pfb_sync_receiver_panel(pfb_sync_receive_state_read($pfb['outpostdir']), pfb_sync_receive_drift($pfb['outpostdir']), pfb_sync_findings_read($pfb['outpostdir']), pfb_sync_copied_read($pfb['outpostdir']));
print pfb_sync_sender_panel(pfb_sync_send_state_read($pfb['outpostdir']));
print_callout('<p><strong>Sync to configured system backup server</strong> sends with configuration changes. <strong>Sync to host(s) defined below</strong> sends after each update.</p>');

include('foot.inc');
?>
