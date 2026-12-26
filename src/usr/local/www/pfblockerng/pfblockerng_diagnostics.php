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

// issue #4301: the traffic simulator
$pfb_sim_result = array();
$pfb_sim_interfaces = get_configured_interface_with_descr() + (ipsec_enabled() ? ['enc0' => 'IPsec'] : []);
if (isset($_POST['simulate'])) {
	[$pfb_sim_params, $pfb_sim_traffic, $input_errors] = pfb_simulator_input($_POST, 'pfb_simulator_behind', $pfb_sim_interfaces);
	if (!$input_errors) {
		$pfb_sim_result = pfb_simulate($pfb_sim_params, $pfb_sim_traffic, 'pfb_core_call', static function (): array {
			exec('/sbin/pfctl -vvsr 2>/dev/null', $rules);
			return pfb_simulator_rules($rules);
		});
		if (isset($pfb_sim_result['error'])) {
			$input_errors[] = 'The traffic could not be simulated: ' . $pfb_sim_result['error'];
			$pfb_sim_result = array();
		}
	}
}
$pfb_sim_linked = pfb_simulator_prefill($_GET, 'pfb_simulator_behind', $pfb_sim_interfaces);
$pfb_sim_form = isset($_POST['simulate']) ? $_POST : $pfb_sim_linked;
$pfb_sim_value = static fn (string $name, string $default = ''): string => is_string($pfb_sim_form["sim_{$name}"] ?? NULL) ? $pfb_sim_form["sim_{$name}"] : $default;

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
$section = new Form_Section('Traffic Simulator');
$section->addInput(new Form_StaticText(
	NULL,
	'Shows why a client does or does not reach a target: the DNS answer with its Group Policies, the IP lists and the firewall rules as they are now. It changes nothing.'
	. '<div class="infoblock"><ul><li>The name is resolved for real: the DNS servers see the query, also for a blocked domain.</li>'
	. '<li>The answer is about a new connection. One that is already open can pass whatever the rules say.</li>'
	. '<li>The query type decides which addresses are tried: simulate again with <strong>AAAA</strong> for IPv6.</li></ul></div>'
));
if ($pfb_sim_linked) {
	$section->addInput(new Form_StaticText(NULL, '<div id="pfb-sim-linked">Opened from a row of Reports. That row shows what happened then, and a simulation what would happen now. If a port forward applies, the row has the target after it: enter the address and port that the client connects to.</div>'));
}
$section->addInput(new Form_Input('sim_target', 'Target', 'text', $pfb_sim_value('target'), ['aria-label' => 'Target', 'placeholder' => 'https://www.example.com/']))
	->setHelp('A URL, a domain or an IP address.');
$section->addInput(new Form_Input('sim_client', 'Client', 'text', $pfb_sim_value('client'), ['aria-label' => 'Client', 'placeholder' => 'IPv4 or IPv6 address']))
	->setHelp('The address of the device. Without it, the DNS answer is that of Baseline alone, and the firewall rules are not simulated. An incoming connection needs it.');
$section->addInput(new Form_Select('sim_direction', 'Direction', $pfb_sim_value('direction', 'out'), PFB_SIMULATOR_DIRECTIONS))
	->setAttribute('aria-label', 'Direction')
	->setHelp('Outgoing: the client is behind this firewall. Incoming: it is outside, and the target is an address of yours, such as the WAN address for a forwarded port.');
$section->addInput(new Form_Input('sim_time', 'Time', 'datetime-local', $pfb_sim_value('time'), ['aria-label' => 'Time']))
	->setHelp('When the Schedules of the Group Policies are read at, in the time zone of the firewall. Default: now.');
$section->addInput(new Form_Select('sim_qtype', 'Query Type', $pfb_sim_value('qtype', 'A'), array_combine(PFB_SIMULATOR_QTYPES, PFB_SIMULATOR_QTYPES)))
	->setAttribute('aria-label', 'Query Type');
$section->addInput(new Form_Select('sim_proto', 'Protocol', $pfb_sim_value('proto', 'tcp'), PFB_SIMULATOR_PROTOCOLS))
	->setAttribute('aria-label', 'Protocol');
$section->addInput(new Form_Input('sim_port', 'Port', 'number', $pfb_sim_value('port'), ['aria-label' => 'Port', 'min' => 1, 'max' => 65535]))
	->setHelp('Default: the port of the URL, or 443.');
$section->addInput(new Form_Select('sim_interface', 'Interface', $pfb_sim_value('interface'),
	['' => 'Automatic'] + $pfb_sim_interfaces))
	->setAttribute('aria-label', 'Interface')
	->setHelp('Where the connection comes in. Default: <strong>Automatic</strong>, the interface that the client is behind, or none for an address of the firewall itself.');
$form->add($section);
$form->addGlobal(new Form_Button('simulate', 'Simulate', NULL, 'fa-solid fa-play'))->addClass('btn-primary');
print($form);
if ($pfb_sim_result) {
	print(pfb_simulator_html($pfb_sim_result));
}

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
?>
<script>
//<![CDATA[
events.push(function() {
	$('#pfb-sim-copy').on('click', function() {
		// The Clipboard API needs HTTPS with a certificate that the browser trusts; execCommand does not
		$('#pfb-sim-report').trigger('select');
		$('#pfb-sim-copied').text(document.execCommand('copy') ? 'Copied.' : 'Not copied. Press Ctrl+C.');
	});
});
//]]>
</script>
<?php
include('foot.inc');
