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
if ((int) $pconfig['varsynctimeout'] > 600) {
	$pconfig['varsynctimeout'] = '600';	// issue #6556: a browser submits no value above the field's maximum
}
// issue #3452: the registry owns the default; the page stores one of the three scope tokens.
$pconfig['syncscope']	= PfbConfig::read('sync/syncscope');

// Select field options
$options_varsynconchanges	= [ 'disabled' => pfb_text('sync.mode.disabled'), 'auto' => pfb_text('sync.mode.auto'), 'manual' => pfb_text('sync.mode.manual') ];
$options_syncscope		= [ PFB_SYNC_POLICY => pfb_text('sync.scope.policy'), 'all' => pfb_text('sync.scope.all'), 'lists' => pfb_text('sync.scope.lists') ];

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
		$input_errors[] = pfb_text('sync.error.privilege');
	}
	elseif (isset($_POST['save'])) {

		// Validate varsynctimeout. Default 150 and max at 600 (seconds)
		$_POST['varsynctimeout'] = (string) min(600, (int) pfb_filter($_POST['varsynctimeout'], PFB_FILTER_NUM, 'Sync', 150));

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
			$input_errors[] = pfb_text('sync.error.scope');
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
							$input_errors[] = pfb_text('sync.error.username');
						}
						if (strlen($value) > 16) {
							$input_errors[] = pfb_text('sync.error.username_length');
						}
						break;
					case 'varsyncpassword':
						$value = pfb_sync_filter_password((string) $value);
						if (preg_match('/^\P{C}*$/Du', $value) !== 1) {
							$input_errors[] = pfb_text('sync.error.password_character', array('number' => $k_field[1] + 1));
						} elseif ($value !== '') {
							$typed_passwords[$k_field[1]] = $value;
						}
						continue 2;
					case 'varsyncstoredrow':
						$pfb_sync_row_origin[$k_field[1]] = (string) $value;
						continue 2;
					case 'varsyncipaddress':
						// Validate IP Address/Hostname
						if (($_POST['varsynconchanges'] !== 'manual') && ($_POST[$key] === '')) {	// only the manual mode uses the targets
							break;	// stored blank: the row may hold another target's host, as Delete renumbers the form
						}
						if (empty(pfb_filter($value, PFB_FILTER_HOSTNAME, 'Sync'))) {
							$input_errors[] = pfb_text('sync.error.host');
							$value = $_POST[$key];	// shown as typed: a blank field would be accepted by the next save
						}
						break;
					case 'varsyncprotocol':
						// Validate Protocol
						if (!in_array($value, array('http', 'https'))) {
							$input_errors[] = pfb_text('sync.error.protocol');
						}
						break;
					case 'varsyncport':
						// Validate Port
						if (!is_port($value)) {
							$input_errors[] = pfb_text('sync.error.port');
						}
						break;
					default:
						continue 2;
				}
				$pfb['sconfig']['row'][$k_field[1]][$k_field[0]] = $value;
			}
		}

		// An unticked Enable box sends no POST field, and pfSense's Add button blanks the value of the box it copies
		// (issue #6344): the field being there is what counts. The XMLRPC sender needs 'on', and '' (not absent) is off.
		foreach (array_keys($rowhelper_exist) as $r_idx) {
			$pfb['sconfig']['row'][$r_idx]['varsyncdestinenable'] = isset($_POST["varsyncdestinenable-{$r_idx}"]) ? 'on' : '';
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
				$input_errors[] = pfb_text('sync.error.not_written');
			}
		}
		if (!$input_errors) {
			// Saving the Sync page is the deliberate role flip: this node may send its policy again (#3452).
			pfb_sync_receive_accepted_clear($pfb['outpostdir']);
			header('Location: /pfblockerng/pfblockerng_sync.php');
			exit;
		} elseif ($typed_passwords) {
			$targets = implode(', ', array_map(static fn($r_idx): string => pfb_text('sync.target', array('number' => $r_idx + 1)), array_keys($typed_passwords)));
			$input_errors[] = pfb_text('sync.error.password_again', array('targets' => $targets));
		}
	}
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.sync'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

pfb_display_top_tabs('sync');
pfb_print_pending_changes_box();

// A viewer refused core's HA Sync privilege can open this page but not save it; say so before a
// Save is refused, and name the privilege an administrator grants to restore it.
if (!$pfb_sync_may_save) {
	print_info_box('<p>' . pfb_text_html('sync.privilege.title') . '</p>'
		. '<p>' . pfb_text_html('sync.privilege.help') . '</p>', 'warning');
}

// foreign key: hasync/synchronizerules is a pfSense core key, not in registry
if (pfblockerng_sync_dnsblip_mismatch($pconfig['syncscope'], $pconfig['varsynconchanges'], PfbConfig::read('gen/enable_cb'),
	PfbConfig::read('dnsbl/pfb_dnsbl'), PfbConfig::read('dnsbl/action'), config_get_path('hasync/synchronizerules'), PfbConfig::read('dns/pfb_dns'))) {
	print_info_box('<p>' . pfb_text_html('sync.dnsbl_ip.title') . '</p>'
		. '<p>' . pfb_text_html('sync.dnsbl_ip.help') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('sync.dnsbl_ip.help.fix') . '</li>'
		. '</ul>', 'warning');
}

$form = new Form(pfb_text('sync.save'));

$section = new Form_Section(pfb_text('sync.section.settings'));
$section->addInput(new Form_StaticText(
	pfb_text('common.links'),
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.aliases') . '</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.rules') . '</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.logs') . '</a></small>'
));

$section->addInput(new Form_Select(
	'varsynconchanges',
	pfb_text('sync.mode.label'),
	$pconfig['varsynconchanges'],
	$options_varsynconchanges
))->setHelp(pfb_text_html('sync.mode.help')
		. '<ul>'
		. '<li>' . pfb_text_html('sync.mode.help.auto') . '</li>'
		. '<li>' . pfb_text_html('sync.mode.help.manual') . '</li>'
		. '</ul>'
		. '<p><span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . pfb_text_html('sync.mode.help.loop') . '</p>');

$section->addInput(new Form_Input(
	'varsynctimeout',
	pfb_text('sync.timeout.label'),
	'number',
	$pconfig['varsynctimeout'],
	[ 'min' => 0, 'max' => 600, 'step' => 50, 'placeholder' => pfb_text('sync.timeout.placeholder') ]
))->setHelp(pfb_text_html('sync.timeout.help'));

$section->addInput(new Form_Select(
	'syncscope',
	pfb_text('sync.scope.label'),
	$pconfig['syncscope'],
	$options_syncscope
))->setHelp(pfb_text_html('sync.scope.help')
		. '<p><span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . pfb_text_html('sync.scope.help.dot') . '</p>'
		. '<div class="infoblock"><p>' . pfb_text_html('sync.scope.help.every') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('sync.scope.help.every.lists') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.every.geoip') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.every.dnsbl') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('sync.scope.help.also') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('sync.scope.help.also.policy') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.also.all') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.also.lists') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('sync.scope.help.local') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('sync.scope.help.local.names') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.local.transport') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.local.dns') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.local.hooks') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('sync.scope.help.when') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('sync.scope.help.when.policy') . '</li>'
		. '<li>' . pfb_text_html('sync.scope.help.when.legacy') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('sync.scope.help.note') . '</p></div>');
$form->add($section);

$section = new Form_Section(pfb_text('sync.section.targets'));
$section->addInput(new Form_StaticText(
	pfb_text('sync.targets.notes'),
	'<small>'
	. pfb_text_html('sync.targets.help') . '<br />'
	. pfb_text_html('sync.targets.help.user') . '<br />'
	. pfb_text_html('sync.targets.help.password')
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

	$target = pfb_text('sync.target', array('number' => $r_id + 1));

	$group = new Form_Group($target);
	$group->addClass('repeatable');
	$group->add(new Form_Checkbox(
		'varsyncdestinenable-' . $r_id,
		NULL,
		NULL,
		isset($row['varsyncdestinenable']) && pfb_cfg_toggle_read($row['varsyncdestinenable']) === PfbToggle::On,
		'on'
	))->setHelp(($numrows == $rowcounter) ? pfb_text_html('common.enable') : NULL)
	  ->setWidth(1);

	$group->add(new Form_Select(
		'varsyncprotocol-' . $r_id,
		NULL,
		$row['varsyncprotocol'],
		[ 'http' => 'http', 'https' => 'https' ]
	))->setHelp(($numrows == $rowcounter) ? pfb_text_html('sync.target.protocol') : NULL)
	  ->setAttribute('size', 1)
	  ->setAttribute('style', 'width: auto')
	  ->setWidth(1);

	$group->add(new Form_Input(
		'varsyncipaddress-' . $r_id,
		NULL,
		'text',
		$row['varsyncipaddress'],
		[ 'placeholder' => pfb_text('sync.target.host') ]
	))->setHelp(($numrows == $rowcounter) ? pfb_text_html('sync.target.host') : NULL)
	  ->setWidth(2);

	$group->add(new Form_Input(
		'varsyncport-' . $r_id,
		NULL,
		'number',
		$row['varsyncport'],
		[ 'min' => 1, 'max' => 65535, 'placeholder' => pfb_text('sync.target.port.placeholder') ]
	))->setHelp(($numrows == $rowcounter) ? pfb_text_html('sync.target.port') : NULL)
	  ->setWidth(1);

	$group->add(new Form_Input(
		'varsyncusername-' . $r_id,
		NULL,
		'text',
		$row['varsyncusername'],
		[ 'placeholder' => pfb_text('sync.target.username.placeholder') ]
	))->setHelp(($numrows == $rowcounter) ? pfb_text_html('sync.target.username') : NULL)
	  ->setWidth(2);

	$group->add(new Form_Input(
		'varsyncpassword-' . $r_id,
		NULL,
		'password',
		'',
		[ 'placeholder' => pfb_text('sync.target.password.placeholder'), 'autocomplete' => 'new-password' ]
	))->setHelp(($numrows == $rowcounter) ? pfb_text_html('sync.target.password') : NULL)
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
		pfb_text('common.delete'),
		null,
		'fa-solid fa-trash-can'
	))->removeClass('btn-primary')->addClass('btn-warning btn-xs')
	  ->setAttribute('style', PFB_LAST_COLUMN_BUTTON_CSS);

	$rowcounter++;
	$section->add($group);
}

$btnadd = new Form_Button(
	'addrow',
	pfb_text('common.add'),
	NULL,
	'fa-solid fa-plus'
);
$btnadd->removeClass('btn-primary')
	->addClass('btn-success btn-xs')
	->setAttribute('title', pfb_text('sync.target.add'));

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
print_callout('<p>' . pfb_text_html('sync.when') . '</p>');

include('foot.inc');
?>
