<?php
/*
 * pfblockerng_safesearch.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2020-2026 Rubicon Communications, LLC (Netgate)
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

global $g, $pfb;
pfb_global();

$pfb['bconfig']	= PfbConfig::readSection('installedpackages/pfblockerngsafesearch');

$pconfig = array();
$pconfig['safesearch_enable']		= PfbConfig::read('ss/safesearch_enable');
$pconfig['safesearch_youtube']		= PfbConfig::read('ss/safesearch_youtube');

// Select field options
$options_safesearch_enable	= ['Disable' => pfb_text('common.disable'), 'Enable' => pfb_text('common.enable')];
$options_safesearch_youtube	= ['Disable' => pfb_text('common.disable'), 'Strict' => pfb_text('safesearch.youtube.strict'), 'Moderate' => pfb_text('safesearch.youtube.moderate')];

// $input_errors is read unconditionally in the render section below, so it must be
// defined on every request path. Initialise it once.
$input_errors = array();

if (isset($_POST['save'])) {

	// Validate Select field (array) options
	$select_options = array(	'safesearch_enable'	=> '',
					'safesearch_youtube'	=> ''
					);

	foreach ($select_options as $s_option => $s_default) {
		// issue #4000: both are single selects; an array, nested or not, is not an option (array_key_exists() throws on a nested one)
		if (!is_string($_POST[$s_option] ?? NULL) || !array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
			$_POST[$s_option] = $s_default;
		}
	}

	if (!$input_errors) {
		$pfb['bconfig']['safesearch_enable']	= $_POST['safesearch_enable']				?: 'Disable';
		$pfb['bconfig']['safesearch_youtube']	= $_POST['safesearch_youtube']				?: 'Disable';

		PfbConfig::writeSection('installedpackages/pfblockerngsafesearch', $pfb['bconfig']);
		if (!pfb_dns_config_write_failed(write_config('[ pfBlockerNG ] Saved SafeSearch configuration'))) {
			pfb_mark_pending_changes();	// applies on the next Update, not on save
			pfb_core_settings_changed(NULL, TRUE);	// Core reads these settings (issue #4031); a failure never undoes the save
			header("Location: /pfblockerng/pfblockerng_safesearch.php?savemsg=" . urlencode(pfb_text('safesearch.saved')));
			exit;
		}
		$input_errors[] = pfb_text('safesearch.error.not_written');
		$pconfig = array_intersect_key($pfb['bconfig'], $pconfig);	// the form as it was posted
	}
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.dns'), pfb_text('tab.dnsbl_safesearch'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

pfb_display_dns_tabs('safesearch');
pfb_print_pending_changes_box();

if (!$input_errors && isset($_REQUEST['savemsg'])) {	// the form posts to its own address, which keeps the last save's message
	$savemsg = htmlspecialchars($_REQUEST['savemsg']);
	print_info_box($savemsg);
}

// Create Form
$form = new Form(pfb_text('common.save'));

$section = new Form_Section(pfb_text('safesearch.section'));
$section->addInput(new Form_StaticText(
	pfb_text('common.links'),
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.aliases') . '</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.rules') . '</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.logs') . '</a></small>'
));

$section->addInput(new Form_StaticText(
	pfb_text('safesearch.note.label'),
	pfb_text_html('safesearch.note') . '<br />'
	. pfb_text_html('safesearch.note.whitelist')
));

$section->addInput(new Form_Select(
	'safesearch_enable',
	pfb_text('safesearch.enable.label'),
	$pconfig['safesearch_enable'],
	$options_safesearch_enable
))->setHelp(pfb_text_html('safesearch.enable.help') . '<br />'
	. pfb_text_html('safesearch.enable.help.ip'))
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'safesearch_youtube',
	pfb_text('safesearch.youtube.label'),
	$pconfig['safesearch_youtube'],
	$options_safesearch_youtube
))->setHelp(pfb_text_html('safesearch.youtube.help', array(), array('link' => '<a target="_blank" rel="noopener noreferrer" href="https://www.youtube.com/check_content_restrictions">'
		. pfb_text_html('safesearch.youtube.help.link') . '</a>')))
  ->setAttribute('style', 'width: auto');
$form->add($section);
print($form);
print_callout('<p>' . pfb_text_html('safesearch.changes_applied') . '</p>');
?>

<?php include('foot.inc');?>
