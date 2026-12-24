<?php
/*
 * pfblockerng_diagnostics.php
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

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

pfb_global();

$input_errors = [];
if (isset($_POST['export'])) {
	try {
		$pfb_export = (new PfbDiagExport(isset($_POST['stand_ins']), pfb_feeds_catalog()))->export('/conf/config.xml');
		header('Content-Type: application/octet-stream');
		header('Content-Length: ' . strlen($pfb_export));
		header('Content-Disposition: attachment; filename="pfblockerng-config-sanitized.xml"');
		header('Cache-Control: private, no-store');
		print($pfb_export);
		exit;
	} catch (RuntimeException $e) {
		$input_errors[] = 'The settings could not be exported: ' . $e->getMessage() . '.';
	}
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('Diagnostics'));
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
$tab_array[]	= array(gettext('Diagnostics'),	TRUE,	'/pfblockerng/pfblockerng_diagnostics.php');
$tab_array[]	= array(gettext('Sync'),	FALSE,	'/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

$form = new Form(FALSE);
$section = new Form_Section('Sanitized Settings Export');
$section->addInput(new Form_StaticText(
	NULL,
	'Downloads the settings of pfBlockerNG in one file to attach to a bug report, and changes nothing. Every setting for a password, key or token is'
	. ' hidden. <strong>Look through the file before you share it.</strong>'
));
$section->addInput(new Form_Checkbox(
	'stand_ins',
	'Privacy',
	'Replace the names and addresses of users and devices',
	TRUE,
	'on'
))->setHelp('Gives each one a made-up stand-in, and removes your descriptions and comments. Default: on.<div class="infoblock"><ul>'
	. '<li>The name of a feed or an alias stays, also with a person\'s name in it, and so does the host name in a feed\'s address.</li>'
	. '<li>A range of addresses keeps its order, but not its size. Two exports have different stand-ins.</li>'
	. '<li>Off: the file has the real names, addresses, descriptions and comments, and any key that you wrote in one. MAC addresses are still replaced.</li>'
	. '</ul></div>');
$form->add($section);
$form->addGlobal(new Form_Button(
	'export',
	'Export',
	NULL,
	'fa-solid fa-download'
))->addClass('btn-primary');
print($form);

include('foot.inc');
