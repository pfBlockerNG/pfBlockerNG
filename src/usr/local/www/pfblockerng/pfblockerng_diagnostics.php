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
	} catch (RuntimeException) {
		$input_errors[] = pfb_text('diagnostics.export.error');
	}
}

// issues #4301, #6136: the traffic simulator
$pfb_sim_result = array();
$pfb_sim_interfaces = get_configured_interface_with_descr() + (ipsec_enabled() ? ['enc0' => 'IPsec'] : []);
if (isset($_POST['simulate'])) {
	[$pfb_sim_params, $pfb_sim_traffic, $input_errors] = pfb_simulator_input($_POST, 'pfb_simulator_behind', $pfb_sim_interfaces);
	if (!$input_errors) {
		$pfb_sim_pf = static function (): array {
			static $lines = NULL;
			if ($lines === NULL) {
				exec('/sbin/pfctl -vvsr 2>/dev/null', $lines);
			}
			return $lines;
		};
		$pfb_sim_result = pfb_simulate($pfb_sim_params, $pfb_sim_traffic, 'pfb_core_call',
		    static fn (): array => pfb_simulator_rules($pfb_sim_pf()), static fn (): array => pfb_simulator_trackers($pfb_sim_pf()));
		if (isset($pfb_sim_result['error'])) {
			$input_errors[] = pfb_text('diagnostics.simulator.error.run', ['reason' => $pfb_sim_result['error']]);
			$pfb_sim_result = array();
		}
	}
}
$pfb_sim_linked = pfb_simulator_prefill($_GET, 'pfb_simulator_behind', $pfb_sim_interfaces);
$pfb_sim_form = isset($_POST['simulate']) ? $_POST : $pfb_sim_linked;
$pfb_sim_value = static fn (string $name, string $default = ''): string => is_string($pfb_sim_form["sim_{$name}"] ?? NULL) ? $pfb_sim_form["sim_{$name}"] : $default;

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.diagnostics'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

pfb_display_top_tabs('diagnostics');
pfb_print_pending_changes_box();
if ($pfb_sim_linked) {
	print_info_box('<span id="pfb-sim-linked">' . pfb_text_html('diagnostics.simulator.linked_notice') . '</span>', 'info');
}
?>
<style>
.pfb-sim-meta {
	display: flex;
	flex-wrap: wrap;
	gap: 8px 20px;
	margin: 0 0 12px 0;
	padding: 8px 10px;
	background: rgba(127, 127, 127, 0.08);
	border-radius: 4px;
}
.pfb-sim-meta-item {
	margin: 0;
}
.pfb-sim-meta-item dt {
	font-size: 11px;
	text-transform: uppercase;
	letter-spacing: 0.03em;
	opacity: 0.75;
	font-weight: 600;
	margin: 0;
}
.pfb-sim-meta-item dd {
	margin: 0;
	font-size: 13px;
}
.pfb-sim-phase {
	margin-bottom: 14px;
}
.pfb-sim-phase h4 {
	font-size: 13px;
	text-transform: uppercase;
	letter-spacing: 0.04em;
	opacity: 0.78;
	margin: 0 0 6px 0;
	padding-bottom: 3px;
	border-bottom: 1px solid rgba(127, 127, 127, 0.25);
}
.pfb-sim-steps {
	list-style: none;
	margin: 0;
	padding: 0;
	display: flex;
	flex-direction: column;
	gap: 6px;
}
.pfb-sim-step {
	padding: 8px 10px;
	border: 1px solid rgba(127, 127, 127, 0.25);
	border-left-width: 4px;
	border-radius: 3px;
}
.pfb-sim-step--pass {
	border-left-color: #5cb85c;
}
.pfb-sim-step--blocked,
.pfb-sim-step--error {
	border-left-color: #d9534f;
}
.pfb-sim-step--alert,
.pfb-sim-step--unknown {
	border-left-color: #f0ad4e;
}
.pfb-sim-step--skipped {
	border-left-color: #999;
	opacity: 0.85;
}
.pfb-sim-step details {
	margin-top: 6px;
	overflow-x: auto;
}
.pfb-sim-step summary {
	display: list-item;
	cursor: pointer;
	font-size: 12px;
	opacity: 0.78;
}
.pfb-sim-table {
	width: auto;
	margin: 4px 0 0;
}
.pfb-sim-table > thead > tr > th,
.pfb-sim-table > tbody > tr > td {
	padding: 3px 20px 3px 0;
}
.pfb-sim-table > thead > tr > th {
	border-bottom-width: 1px;
	font-size: 12px;
}
@media (max-width: 767px) {	/* one line for each cell, with its label */
	.pfb-sim-table > thead,
	.pfb-sim-table > tbody > tr > td:empty {
		display: none;
	}
	.pfb-sim-table {
		width: 100%;
	}
	.pfb-sim-table > tbody > tr {
		display: block;
		padding: 4px 0;
	}
	.pfb-sim-table > tbody > tr + tr,
	.pfb-sim-table + .pfb-sim-table > tbody > tr {
		border-top: 1px solid rgba(127, 127, 127, 0.25);
	}
	.pfb-sim-table > tbody > tr > td {
		display: block;
		padding: 1px 0;
		border: 0;
		overflow-wrap: anywhere;
	}
	.pfb-sim-table > tbody > tr > td::before {
		content: attr(data-label) ": ";
		font-weight: 600;
	}
}
#pfb-sim-report {
	font-family: monospace;
	font-size: 12px;
	margin-bottom: 8px;
	background: rgba(127, 127, 127, 0.08);
	border-color: rgba(127, 127, 127, 0.25);
	color: inherit;
}
#pfb-sim-result h3 {
	font-size: 15px;
	font-weight: 600;
	margin: 14px 0 8px;
}
.pfb-sim-how {
	display: block;
	margin-top: 4px;
	padding: 4px 0;
	border: 0;
	background: none;
	color: inherit;
	font-size: 13px;
	text-align: left;
	text-decoration: underline;
}
.pfb-sim-change {	/* on its own in the middle, where the browser cannot place it at the link */
	height: fit-content;
	margin: auto;
	max-height: calc(100dvh - 20px);
	max-width: min(60ch, 100vw - 40px);
	overflow: auto;
	overflow-wrap: anywhere;
	padding: 12px 14px;
	width: fit-content;
}
@supports (position-area: bottom) {
	.pfb-sim-change {
		inset: auto;
		margin: 4px 12px 4px 0;
		max-height: calc(100% - 8px);
		position-area: bottom span-right;
		position-try: flip-block;
	}
}
.pfb-sim-change ul {
	margin: 6px 0 0;
	padding-left: 1.2em;
}
.pfb-sim-change li {
	margin-bottom: 6px;
}
.pfb-sim-change p {
	margin: 6px 0 0;
}
.pfb-sim-change a {
	color: inherit;
	text-decoration: underline;
}
/* pfSense paints a button's icon white, also on the white button of its light theme */
#sim_clear .icon-embed-btn {
	color: inherit;
}
</style>
<?php
$form = new Form(FALSE);
$section = new Form_Section(pfb_text('diagnostics.simulator.section.title'));
$section->addInput(new Form_Input('sim_target', pfb_text('diagnostics.simulator.field.target'), 'text', $pfb_sim_value('target'), [
	'aria-label' => pfb_text('diagnostics.simulator.field.target'),
	'placeholder' => 'https://www.example.com/',
]))->setHelp(pfb_text_html('diagnostics.simulator.field.target.help')
	. '<div class="infoblock"><p>' . pfb_text_html('diagnostics.simulator.intro') . '</p><ul>'
	. '<li>' . pfb_text_html('diagnostics.simulator.intro.live_dns') . '</li>'
	. '<li>' . pfb_text_html('diagnostics.simulator.intro.new_connection') . '</li>'
	. '<li>' . pfb_text_html('diagnostics.simulator.intro.qtype') . '</li>'
	. '</ul></div>');
$section->addInput(new Form_Input('sim_client', pfb_text('diagnostics.simulator.field.client'), 'text', $pfb_sim_value('client'), [
	'aria-label' => pfb_text('diagnostics.simulator.field.client'),
	'placeholder' => pfb_text('diagnostics.simulator.field.client.placeholder'),
]))->setHelp(pfb_text_html('diagnostics.simulator.field.client.help'));
$section->addInput(new Form_Select('sim_direction', pfb_text('diagnostics.simulator.field.direction'), $pfb_sim_value('direction', 'out'), pfb_simulator_directions()))
	->setAttribute('aria-label', pfb_text('diagnostics.simulator.field.direction'))
	->setHelp(pfb_text_html('diagnostics.simulator.field.direction.help'));
$section->addInput(new Form_Input('sim_time', pfb_text('diagnostics.simulator.field.time'), 'datetime-local', $pfb_sim_value('time'), [
	'aria-label' => pfb_text('diagnostics.simulator.field.time'),
]))->setHelp(pfb_text_html('diagnostics.simulator.field.time.help'));
$section->addInput(new Form_Select('sim_qtype', pfb_text('diagnostics.simulator.field.qtype'), $pfb_sim_value('qtype', 'A'), array_combine(PFB_SIMULATOR_QTYPES, PFB_SIMULATOR_QTYPES)))
	->setAttribute('aria-label', pfb_text('diagnostics.simulator.field.qtype'));
$section->addInput(new Form_Select('sim_proto', pfb_text('diagnostics.simulator.field.proto'), $pfb_sim_value('proto', 'tcp'), pfb_simulator_protocols()))
	->setAttribute('aria-label', pfb_text('diagnostics.simulator.field.proto'));
$section->addInput(new Form_Input('sim_port', pfb_text('diagnostics.simulator.field.port'), 'number', $pfb_sim_value('port'), [
	'aria-label' => pfb_text('diagnostics.simulator.field.port'),
	'min' => 1,
	'max' => 65535,
]))->setHelp(pfb_text_html('diagnostics.simulator.field.port.help'));
$section->addInput(new Form_Select('sim_interface', pfb_text('diagnostics.simulator.field.interface'), $pfb_sim_value('interface'),
	['' => pfb_text('diagnostics.simulator.field.interface.auto')] + $pfb_sim_interfaces))
	->setAttribute('aria-label', pfb_text('diagnostics.simulator.field.interface'))
	->setHelp(pfb_text_html('diagnostics.simulator.field.interface.help'));
$form->add($section);
$form->addGlobal(new Form_Button('simulate', pfb_text('diagnostics.simulator.button.simulate'), NULL, 'fa-solid fa-play'))->addClass('btn-primary');
if ($pfb_sim_result) {
	$form->addGlobal(new Form_Button('sim_clear', pfb_text('diagnostics.simulator.button.clear'), '/pfblockerng/pfblockerng_diagnostics.php', 'fa-solid fa-eraser'));
}
print($form);
if ($pfb_sim_result) {
	print(pfb_simulator_html($pfb_sim_result));
}

$form = new Form(FALSE);
$section = new Form_Section(pfb_text('diagnostics.export.section.title'));
$section->addInput(new Form_StaticText(
	pfb_text('diagnostics.export.file.label'),
	pfb_text_html('diagnostics.export.intro')
));
$section->addInput(new Form_Checkbox(
	'stand_ins',
	pfb_text('diagnostics.export.privacy.label'),
	pfb_text('diagnostics.export.privacy.checkbox'),
	TRUE,
	'on'
))->setHelp(
	pfb_text_html('diagnostics.export.privacy.help')
	. '<div class="infoblock"><ul>'
	. '<li>' . pfb_text_html('diagnostics.export.privacy.help.feeds') . '</li>'
	. '<li>' . pfb_text_html('diagnostics.export.privacy.help.ranges') . '</li>'
	. '<li>' . pfb_text_html('diagnostics.export.privacy.help.off') . '</li>'
	. '</ul></div>'
);
$form->add($section);
$form->addGlobal(new Form_Button(
	'export',
	pfb_text('diagnostics.export.button'),
	NULL,
	'fa-solid fa-download'
))->addClass('btn-primary');
print($form);
?>
<script>
//<![CDATA[
events.push(function() {
	var copiedMsg = <?= json_encode(pfb_text('diagnostics.simulator.result.copied'), JSON_HEX_TAG | JSON_HEX_AMP) ?>;
	var copyFailedMsg = <?= json_encode(pfb_text('diagnostics.simulator.result.copy_failed'), JSON_HEX_TAG | JSON_HEX_AMP) ?>;
	function syncSimulatorFields() {
		$('#sim_port').prop('disabled', $('#sim_proto').val() === 'icmp');
		$('#sim_qtype').prop('disabled', $('#sim_direction').val() === 'in');
	}
	$('#sim_proto, #sim_direction').on('change', syncSimulatorFields);
	syncSimulatorFields();
	$('#pfb-sim-copy').on('click', function() {
		// The Clipboard API needs HTTPS with a certificate that the browser trusts; execCommand does not
		$('#pfb-sim-report').trigger('select');
		$('#pfb-sim-copied').text(document.execCommand('copy') ? copiedMsg : copyFailedMsg);
	});
});
//]]>
</script>
<?php
include('foot.inc');
