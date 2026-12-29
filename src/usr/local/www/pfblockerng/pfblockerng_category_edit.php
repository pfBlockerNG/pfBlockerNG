<?php
/*
 * pfblockerng_category_edit.php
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

require_once('util.inc');
require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $group, $pfb;
pfb_global();

$text = static fn(string $key): string => is_string($_REQUEST[$key] ?? NULL) ? $_REQUEST[$key] : '';
$gtype = isset(PFB_GROUPS_SECTIONS[$text('type')]) ? $text('type') : 'dnsbl';

// What the search field below the table offers
if (isAjax() && isset($_GET['term'])) {
	echo json_encode(pfb_group_entry_search($gtype, $text('term')));
	exit;
}

$rowid = ctype_digit($text('rowid')) ? (int) $text('rowid') : 0;
$input_errors = array();

if ($_POST && isset($_POST['save'])) {
	$saved = pfb_group_save($_POST, $gtype, $rowid);
	if (!$saved['errors']) {
		header('Location: ' . pfb_group_url($gtype, $saved['rowid']) . '&saved=1');
		exit;
	}
	$input_errors = array_map('htmlspecialchars', $saved['errors']);
}

$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
$stored = is_array($groups[$rowid] ?? NULL) ? $groups[$rowid] : array();
$rows = pfb_group_rows_stored(is_array($stored['item'] ?? NULL) ? $stored['item'] : array());
$pconfig = pfb_group_settings_shown($gtype, $stored);
$pconfig['aliasname_loaded'] = $pconfig['aliasname'];

if ($input_errors) {	// the form as it was posted
	$pconfig = array_replace(array_fill_keys(pfb_group_other_settings($gtype)[0], ''), array_intersect_key(array_filter($_POST, 'is_string'), $pconfig)) + $pconfig;
	$pconfig['aliasname_loaded'] = $text('aliasname_loaded');	// not the name stored by now (issue #3955)
	$rows = pfb_group_rows_posted($_POST);
} elseif (in_array($text('act'), array('add', 'addgroup'), TRUE)) {
	$prefill = pfb_group_prefill($gtype, $text('act'), $text('atype'), $groups);
	if ($prefill === NULL) {	// the Feeds page may have been drawn from another catalog than the one in use now
		$input_errors[] = pfb_text_html('group.error.catalog', array('name' => $text('atype')));
		[$rowid, $stored, $rows] = array(count($groups), array(), array());
	} else {
		[$rowid, $stored, $added] = $prefill;
		$rows = array_merge(pfb_group_rows_stored(is_array($stored['item'] ?? NULL) ? $stored['item'] : array()), $added);
	}
	$pconfig = pfb_group_settings_shown($gtype, $stored);
	$pconfig['aliasname_loaded'] = isset($groups[$rowid]) ? $pconfig['aliasname'] : '';
}
$choices = pfb_group_choices($gtype, $stored);
if (!isset($choices['action'][$pconfig['action']])) {
	$pconfig['action'] = 'Disabled';
}

$type = array('ipv4' => 'IPv4', 'ipv6' => 'IPv6', 'dnsbl' => 'DNSBL')[$gtype];
$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), $gtype === 'dnsbl' ? gettext('DNS') : gettext('IP'), $gtype === 'dnsbl' ? gettext('DNSBL Groups') : $type);
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', $gtype === 'dnsbl' ? '/pfblockerng/pfblockerng_dns_general.php' : '/pfblockerng/pfblockerng_ip.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

// Define default Alerts Tab href link (Top row)
$get_req = pfb_alerts_default_page();

$tab_array	= array();
$tab_array[]	= array(gettext('General'),	FALSE,			'/pfblockerng/pfblockerng_general.php');
$tab_array[]	= array(gettext('IP'),		$gtype !== 'dnsbl',		'/pfblockerng/pfblockerng_ip.php');
$tab_array[]	= array(gettext('DNS'),	$gtype === 'dnsbl',	'/pfblockerng/pfblockerng_dns_general.php');
$tab_array[]	= array(gettext('Update'),	FALSE,			'/pfblockerng/pfblockerng_update.php');
$tab_array[]	= array(gettext('Reports'),	FALSE,			"/pfblockerng/pfblockerng_alerts.php{$get_req}");
$tab_array[]	= array(gettext('Feeds'),	FALSE,			'/pfblockerng/pfblockerng_feeds.php');
$tab_array[]	= array(gettext('Logs'),	FALSE,			'/pfblockerng/pfblockerng_log.php');
$tab_array[]	= array(gettext('Diagnostics'),	FALSE,			'/pfblockerng/pfblockerng_diagnostics.php');
$tab_array[]	= array(gettext('Sync'),	FALSE,			'/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);

$tab_array 	= array();
if ($gtype !== 'dnsbl') {
	$tab_array[]	= array(gettext('General'),	FALSE,			'/pfblockerng/pfblockerng_ip.php');
	$tab_array[]	= array(gettext('IPv4'),	$gtype === 'ipv4',	'/pfblockerng/pfblockerng_category.php?type=ipv4');
	$tab_array[]	= array(gettext('IPv6'),	$gtype === 'ipv6',	'/pfblockerng/pfblockerng_category.php?type=ipv6');
	$tab_array[]	= array(gettext('GeoIP'),	FALSE,			'/pfblockerng/pfblockerng_category.php?type=geoip');
	$tab_array[]	= array(gettext('Reputation'),	FALSE,			'/pfblockerng/pfblockerng_reputation.php');
	$tab_array[]	= array(gettext('CrowdSec'),	FALSE,			'/pfblockerng/pfblockerng_crowdsec.php');
}
else {
	$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
	$tab_array[]	= array(gettext('Status'),	FALSE,	'/pfblockerng/pfblockerng_dns_status.php');
	$tab_array[]	= array(gettext('DNSBL'),	FALSE,	'/pfblockerng/pfblockerng_dnsbl.php');
	$tab_array[]	= array(gettext('DNSBL Groups'),	$gtype === 'dnsbl',	'/pfblockerng/pfblockerng_category.php?type=dnsbl');
	$tab_array[]	= array(gettext('DNSBL Category'),	FALSE,			'/pfblockerng/pfblockerng_blacklist.php');
	$tab_array[]	= array(gettext('DNSBL SafeSearch'),	FALSE,			'/pfblockerng/pfblockerng_safesearch.php');
	$tab_array[]	= array(gettext('User Groups'),	FALSE,	'/pfblockerng/pfblockerng_user_groups.php');
	$tab_array[]	= array(gettext('Group Policies'),	FALSE,	'/pfblockerng/pfblockerng_group_policies.php');
}
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

if (isset($_GET['saved'])) {
	print_info_box(pfb_text_html('group.saved'), 'success');
}

$form = new Form("Save {$type} Settings");
foreach (array('type' => $gtype, 'rowid' => (string) $rowid, 'aliasname_loaded' => $pconfig['aliasname_loaded']) as $key => $value) {
	$form->addGlobal(new Form_Input($key, $key, 'hidden', $value));
}

// Build 'Shortcut Links' section
$section = new Form_Section('Info');
$section->addInput(new Form_StaticText(
	'Links',
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">Firewall Aliases</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">Firewall Rules</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">Firewall Logs</a></small>'
));

$group = new Form_Group('Name / Description');
$group->add(new Form_Input(
	'aliasname',
	'Name (No spaces or special/Int. chars)',
	'text',
	$pconfig['aliasname']
))->setWidth(3);

$group->add(new Form_Input(
	'description',
	'Description',
	'text',
	$pconfig['description']
))->setWidth(6);
$section->add($group);

$length_txt = '';
if ($gtype !== 'dnsbl') {
	$length_txt = "&nbsp;( Max 24 characters )";
}

$section->addInput(new Form_StaticText(
	NULL,
	"Enter Name{$length_txt} and Description."
	. '<div class="infoblock alert-info clearfix">'
	. 'Do not prefix the Alias Name with <strong>pfB_</strong> or <strong>pfb_</strong><br />'
	. 'Do not add a <strong>_v4</strong> or <strong>_v6</strong> suffix to the Alias Name.<br />'
	. '<strong>Names must be unique.</strong><br />'
	. '<strong>International, special or space characters are not allowed.</strong>'
	. '</div>'));

$form->add($section);

// The entries of the group
$with = array('feeds' => array_column(array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'is_array'), NULL, 'id'), 'catalog' => pfb_catalog_feeds($gtype),
	'scripts' => $gtype === 'dnsbl' ? array('pre' => array(), 'post' => array()) : pfb_list_script_options('ip', pfb_list_scripts_core(), $rows),
	'providers' => $gtype === 'dnsbl' ? pfb_category_providers() : array());
$scripts_shown = $with['scripts'] !== array('pre' => array(), 'post' => array());

$table = '<table class="table table-striped table-condensed" id="pfb_entries"><thead><tr><th>' . pfb_text_html('feed.name.label') . '</th><th>' . pfb_text_html('feeds.kind.label') . '</th><th>'
	. pfb_text_html('group.state.label') . '</th>' . ($gtype === 'dnsbl' ? '<th>' . pfb_text_html('group.action.label') . '</th>' : '')
	. ($scripts_shown ? '<th>' . pfb_text_html('feed.script.pre') . '</th><th>' . pfb_text_html('feed.script.post') . '</th>' : '') . '<th></th></tr></thead><tbody>';
foreach (array_values($rows) as $n => $row) {
	$table .= pfb_group_row_html($gtype, (string) $n, $row, $with);
}
$table .= '</tbody></table>';
foreach (array('pfb_entry_plain' => FALSE, 'pfb_entry_named' => TRUE) as $id => $named) {
	$table .= "<template id=\"{$id}\">" . pfb_group_row_html($gtype, 'N', PFB_ENTRY_ROW, $with, $named) . '</template>';
}

$section = new Form_Section(pfb_text('group.section.entries'), 'groupentries');
$section->addInput(new Form_StaticText(NULL, '<div class="table-responsive">' . $table . '</div>'));
$buttons = '<button type="button" class="btn btn-xs btn-primary" id="enableall"><i class="fa-solid fa-toggle-on icon-embed-btn" aria-hidden="true"></i>' . pfb_text_html('group.enable_all') . '</button> '
	. '<a class="btn btn-xs btn-success" id="addsource" target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars(pfb_feed_url($gtype, '', PFB_FEED_TYPED)) . '"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i>'
	. pfb_text_html('feeds.add_source') . '</a>';
$section->addInput(new Form_Input('addentry', pfb_text('group.add.label'), 'search', '', array('autocomplete' => 'off', 'placeholder' => pfb_text('group.add.placeholder'))))
	->setHelp(($gtype === 'dnsbl' ? pfb_text_html('group.add.help.dnsbl') : pfb_text_html('group.add.help.ip')) . '<br />' . $buttons);
$help = $gtype === 'dnsbl' ? '<p>' . pfb_text_html('group.help.permit') . '</p>'
	: '<p>' . pfb_text_html('group.help.alias') . '</p><ul><li>' . pfb_text_html('group.help.alias.inbound') . '</li><li>' . pfb_text_html('group.help.alias.outbound') . '</li><li>'
		. pfb_text_html('group.help.alias.both') . '</li></ul>' . ($scripts_shown ? '<dl class="dl-horizontal">' . pfb_category_script_help('ip')['guide'] . '</dl>' : '');
$section->addInput(new Form_StaticText(NULL, '<div class="infoblock"><p>' . pfb_text_html('group.help.entries') . '</p>' . $help . '</div>'));
$form->add($section);

// Print Customization section
if ($gtype !== 'dnsbl') {
	$action_txt = "Default: <strong>Disabled</strong>
			<br />For automatic rules, also set <strong>Firewall 'Auto' Rule Order</strong> on <strong>IP</strong>.
			<br />Guidelines:
			<div class=\"infoblock alert-info clearfix\">
				<dl>
					<dt><strong>Disabled</strong></dt><dd>This list is not used.</dd>
					<dt>Automatic rules</dt><dd><strong>Deny Inbound</strong>, <strong>Deny Outbound</strong> and <strong>Deny Both</strong> create block or reject rules.
						<strong>Permit Inbound</strong>, <strong>Permit Outbound</strong> and <strong>Permit Both</strong> create pass rules that take priority over Deny rules.
						<strong>Match Inbound</strong>, <strong>Match Outbound</strong> and <strong>Match Both</strong> create match rules that only log the traffic.</dd>
					<dt>Aliases only</dt><dd><strong>Alias Deny</strong>, <strong>Alias Permit</strong>, <strong>Alias Match</strong> and <strong>Alias Native</strong> create an <a href=\"/firewall_aliases.php\">alias</a> for use in your own rules.</dd>
					<dt><strong>Exempt</strong></dt><dd>Takes the addresses of this group out of the block lists of all IP groups. It creates no rule and no alias. It does not change countries or addresses typed in a <strong>Custom Source</strong> without domain names.
						It takes IPv4 from <code>/8</code> to <code>/32</code> and IPv6 from <code>/32</code> to <code>/128</code>.</dd>
				</dl>
				<p>Start your own rule descriptions with <code>pfb_</code> so the widget counts them. Do not use <code>pfB_</code>; pfBlockerNG removes rules with that prefix.</p>
			</div>";
}
else {
	$action_txt = "Default: <strong>Disabled</strong><br />Select <strong>Enable</strong> to activate this DNSBL group. Each entry's <strong>Action</strong> then blocks or allows its domains.";
}

$section = new Form_Section('Settings');
$section->addInput(new Form_Select(
	'action',
	'Action',
	$pconfig['action'],
	$choices['action']
))->setHelp($action_txt)
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'sort',
	pfb_text('group.sort.label'),
	$pconfig['sort'],
	$choices['sort']
))->setHelp(pfb_text_html('group.sort.help'))
  ->setAttribute('style', 'width: auto');

if ($gtype !== 'dnsbl') {

	$section->addInput(new Form_Select(
		'aliaslog',
		'Enable Logging',
		$pconfig['aliaslog'],
		$choices['aliaslog']
	))->setHelp('Default: <strong>Enabled</strong><br />Select - Logging to Status: System Logs: FIREWALL ( Log )<br />'
		. 'This can be overridden by <strong>Force Global IP Logging</strong> on <strong>IP</strong>.')
	  ->setAttribute('style', 'width: auto');

	$section->addInput(new Form_Select(
		'stateremoval',
		'States Removal',
		$pconfig['stateremoval'],
		$choices['stateremoval']
	))->setHelp('With <strong>Kill States</strong> on <strong>IP</strong> enabled, you can disable states removal for this alias.');

	$form->add($section);

	// Print Advanced Firewall Rule Settings (Inbound and Outbound) section
	foreach (array( 'In' => 'Source', 'Out' => 'Destination') as $adv_mode => $adv_type) {

		$advmode = strtolower($adv_mode);

		$section = new Form_Section("Advanced {$adv_mode}bound Firewall Rule Settings", "adv{$advmode}boundsettings", COLLAPSIBLE|SEC_CLOSED);
		$section->addInput(new Form_StaticText(
			NULL,
			'By default, ' . strtolower($adv_mode) . 'bound automatic rules use any port, any protocol, any '
			. (($adv_type == 'Source') ? 'destination' : 'source') . ' and any gateway. '
			. "The settings in this section customize the {$advmode}bound automatic rules."));

		$section->addInput(new Form_Checkbox(
			'autoaddrnot_' . $advmode,
			"Invert {$adv_type}",
			NULL,
			$pconfig['autoaddrnot_' . $advmode] === 'on',
			'on'
		))->setHelp("Option to invert the sense of the match. ie - Not (!) {$adv_type} Address(es)");

		$group = new Form_Group("Custom DST Port");
		$group->add(new Form_Checkbox(
			'autoports_' . $advmode,
			'Custom DST Port',
			NULL,
			$pconfig['autoports_' . $advmode] === 'on',
			'on'
		))->setHelp('Enable')
		  ->setWidth(2);

		$group->add(new Form_Input(
			'aliasports_' . $advmode,
			'Custom Port',
			'text',
			$pconfig["aliasports_{$advmode}"]
		))->setHelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=port">Add or edit aliases</a><br />'
				. 'Do not enter port numbers directly.<br />Do not use <code>pfB_</code> in the port alias name.<br />Must be a Port-type alias.')
		  ->setWidth(8);
		$section->add($group);

		if ($adv_type == 'Source') {
			$custom_location = 'Destination';
		} else {
			$custom_location = 'Source';
		}

		$group = new Form_Group("Custom {$custom_location}");
		$group->add(new Form_Checkbox(
			'autoaddr_' . $advmode,
			"Custom {$custom_location}",
			NULL,
			$pconfig["autoaddr_{$advmode}"] === 'on',
			'on'
		))->setHelp('Enable')->setWidth(1);

		$group->add(new Form_Checkbox(
			'autonot_' . $advmode,
			NULL,
			NULL,
			$pconfig["autonot_{$advmode}"] === 'on',
			'on'
		))->setHelp('Invert')->setWidth(1);

		$group->add(new Form_Input(
			'aliasaddr_' . $advmode,
			"Custom {$custom_location}",
			'text',
			$pconfig['aliasaddr_' . $advmode]
		))->sethelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=ip">Add or edit aliases</a><br />'
			. 'Do not enter addresses directly.<br />Do not use <code>pfB_</code> in the address-type (Host/Network/URL/URL Table) alias name.<br />'
			. "Select <strong>Invert</strong> to invert the sense of the match: Not (!) {$custom_location} Address(es).<br />Must be an address-type (Host, Network, URL or URL Table) alias.")
		  ->setWidth(8);
		$section->add($group);

		$group = new Form_Group('Custom Protocol');
		$group->add(new Form_Select(
			'autoproto_' . $advmode,
			NULL,
			$pconfig['autoproto_' . $advmode],
			$choices['autoproto_' . $advmode]
		))->setHelp("<strong>Default: Any</strong><br />Select the Protocol used for {$adv_mode}bound Firewall Rule(s).<br />"
				. "<span class=\"text-danger\"><strong>Warning:</strong></span> Do not use 'Any' with <strong>Advanced {$adv_mode}bound Firewall Rule Settings</strong>; it bypasses these settings.");
		$section->add($group);

		$group = new Form_Group('Custom Gateway');
		$group->add(pfb_name_select(
			'agateway_' . $advmode,
			NULL,
			(string) $pconfig['agateway_' . $advmode],
			$choices['agateway_' . $advmode]
		))->setHelp('Select alternate Gateway or keep \'default\' setting.');

		$section->add($group);
		$form->add($section);
	}
}

if ($gtype === 'dnsbl') {

	$section->addInput(new Form_Select(
		'order',
		'Group Order',
		$pconfig['order'],
		$choices['order']
	))->setHelp('Default: <strong>Default</strong><br />'
			. 'When set to <strong>Primary</strong>, this DNSBL group is processed before all other DNSBL groups and categories.')
	  ->setAttribute('style', 'width: auto');

	$log_text = '<p><strong>Default</strong> inherits <strong>Global Logging/Blocking Mode</strong> from <strong>DNS</strong> &gt; <strong>DNSBL</strong>. New DNSBL groups start on <strong>Default</strong>. '
			. 'When <strong>Global Application Mode</strong> is <strong>Override</strong>, the global mode applies instead and this choice is kept for later.</p>'
			. pfb_dnsbl_mechanism_help()
			. '<p>Logged blocks appear on <strong>Reports</strong> &gt; <strong>Alerts</strong>; no-logging modes only count them. Changes take effect when saved changes are applied.</p>';

	$section->addInput(new Form_Select(
		'logging',
		'Logging/Blocking Mode',
		$pconfig['logging'],
		$choices['logging']
	))->setHelp($log_text)
	  ->setAttribute('style', 'width: auto');

	$section->addInput(new Form_Checkbox(
		'filter_top1m',
		'TOP1M Whitelist',
		'Enable',
		$pconfig['filter_top1m'] === 'on',
		'on'
	))->setHelp('When <strong>TOP1M</strong> is enabled on <strong>DNS</strong> &gt; <strong>DNSBL</strong>, this group no longer blocks a name in the TOP1M list or its <code>www.</code> form; deeper subdomains stay blocked. '
			. 'Groups without this box still block those names. The names in a <strong>Custom Source</strong> set to <strong>Deny</strong> stay blocked, and one set to <strong>Permit</strong> always takes precedence. '
			. 'Settings saved before a package upgrade apply after the next DNSBL update.');

	$form->add($section);
}

if ($gtype === 'ipv4') {
	$section = new Form_Section('Advanced Settings', 'advancedtunable', COLLAPSIBLE|SEC_CLOSED);
	$section->addInput(new Form_StaticText(
		NULL,
		'These are \'Advanced\' settings and are typically best left at Default settings!')
	);
	$section->addInput(new Form_Select(
		'suppression_cidr',
		'CIDR Limit',
		$pconfig['suppression_cidr'],
		$choices['suppression_cidr']
	))->setHelp('When <strong>Private and Reserved Address Filter</strong> is on in <strong>IP</strong>, this limits the CIDR size for this whole IPv4 alias (excluding countries, AS numbers and <strong>Custom Sources</strong>, and not with the action <strong>Exempt</strong>).<br />'
		. 'Default: <strong>Disabled</strong> (uses <strong>CIDR Limit</strong> on <strong>IP</strong>)')
	  ->setAttribute('style', 'width: auto');
	$form->add($section);
}
print($form);

if ($gtype === 'dnsbl') {
	print_callout('<p>Saved changes are applied automatically at a schedule check, normally within 15 minutes while pfBlockerNG is enabled. '
			. 'To apply them now, open <a href="/pfblockerng/pfblockerng_update.php">Update</a>, set <strong>Run Scope</strong> to <strong>DNSBL</strong> or <strong>Both</strong>, then use <strong>Run Now</strong>.</p>
			<p>DNSBL groups are processed in their order on <strong>DNSBL Groups</strong>. Set <strong>Group Order</strong> to <strong>Primary</strong> to process a group first.</p>');
}
else {
	print_callout('<p>Saved changes are applied automatically at a schedule check, normally within 15 minutes while pfBlockerNG is enabled. '
			. 'To apply them now, open <a href="/pfblockerng/pfblockerng_update.php">Update</a>, set <strong>Run Scope</strong> to <strong>IP</strong> or <strong>Both</strong>, then use <strong>Run Now</strong>.</p>');
}

$aliases = $gtype === 'dnsbl' ? array('ports' => array(), 'networks' => array()) : pfb_alias_autocomplete_lists(config_get_path('aliases/alias', []));	// a pfSense core section
$json = static fn(mixed $value): string => json_encode($value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
?>
<script type="text/javascript">
//<![CDATA[
var pagetype = <?=$json($gtype === 'dnsbl' ? 'dnsbl' : 'advanced')?>;
var portsarray = <?=$json(array_map('strval', array_keys($aliases['ports'])))?>;
var networksarray = <?=$json(array_map('strval', array_keys($aliases['networks'])))?>;

events.push(function() {
	const table = document.getElementById('pfb_entries');
	function reorder() {	// gives each row that has none its controls
<?php if ($pconfig['sort'] !== 'sort') { ?>
		pfb_reorder_init('#pfb_entries > tbody', 'tr', null, <?=config_path_enabled('system/webgui', 'roworderdragging') ? 'false' : 'true'?>);
<?php } ?>
	}
	$('#addentry').autocomplete({
		minLength: 0,
		delay: 200,
		source: <?=$json("/pfblockerng/pfblockerng_category_edit.php?type={$gtype}")?>,
		select: function(event, ui) {
			event.preventDefault();
			this.value = '';
			const row = pfb_group_entry_add(document, ui.item);
			reorder();
			pfb_chg_state_bkgd();
			row.scrollIntoView({block: 'nearest'});
		},
		focus: function(event) { event.preventDefault(); }	// or the arrow keys put the entry's ID in the field
	}).on('focus', function() {
		$(this).autocomplete('search');
	}).on('keydown', function(event) {
		if (event.key === 'Enter') { event.preventDefault(); }	// chooses an entry, and does not save the group
	});
	$(table).on('click', '.pfb-entry-remove', function() { $(this).closest('tr').remove(); });
	$('#enableall').click(function() {
		$(table).find('[name^=state-]').val('Enabled');
		pfb_chg_state_bkgd();
	});
	reorder();
});
//]]>
</script>
<style>
#pfb_entries .form-control { min-width: 8em; }	/* or a full table squeezes them until their text is gone */
</style>
<?=pfb_category_edit_js_asset_render()?>
<?php include('foot.inc');?>
