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

// What the panel below the table adds
if (isAjax() && isset($_GET['term'])) {
	echo json_encode(pfb_group_entry_search($gtype, $text('kind'), $text('term')));
	exit;
}
if (isAjax() && isset($_POST['newlist'])) {
	echo json_encode(pfb_group_new_list($_POST, $gtype));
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
	$input_errors = $saved['errors'];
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
	$prefill = pfb_group_prefill($gtype, $text('act'), $text('atype'), $groups, $text('category'), is_string($_GET['into'] ?? NULL) ? $_GET['into'] : NULL);
	if ($prefill === NULL) {	// the Feeds page may have been drawn from another catalog than the one in use now
		$input_errors[] = pfb_text('group.error.catalog', array('name' => $text('atype')));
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

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', $gtype === 'dnsbl' ? pfb_text('tab.dns') : pfb_text('tab.ip'), $gtype === 'dnsbl' ? pfb_text('tab.dnsbl_groups') : pfb_list_type_name($gtype));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', $gtype === 'dnsbl' ? '/pfblockerng/pfblockerng_dns_general.php' : '/pfblockerng/pfblockerng_ip.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

if ($gtype === 'dnsbl') {
	pfb_display_dns_tabs('groups');
} else {
	pfb_display_ip_tabs($gtype);
}
pfb_print_pending_changes_box();

if (!$input_errors && isset($_GET['saved'])) {
	print_info_box(pfb_text_html('group.saved'), 'success');
}
$pfb_alias_warnings = $gtype === 'dnsbl' ? array() : pfb_custom_alias_warnings((string) ($stored['action'] ?? ''), $stored, array($gtype === 'ipv6' ? '_v6' : '_v4'));	// issue #6588
foreach (pfb_custom_alias_boxes($pfb_alias_warnings) as $pfb_box_class => $pfb_box_html) {
	print_info_box($pfb_box_html, $pfb_box_class);
}

$form = new Form(pfb_text('group.save', array('type' => pfb_list_type_name($gtype))));
foreach (array('type' => $gtype, 'rowid' => (string) $rowid, 'aliasname_loaded' => $pconfig['aliasname_loaded']) as $key => $value) {
	$form->addGlobal(new Form_Input($key, $key, 'hidden', $value));
}

$section = new Form_Section(pfb_text('group.section.info'));
if (($prefill ?? NULL) !== NULL && $text('act') === 'add') {
	$section->addInput(pfb_group_add_to($gtype, $text('atype'), $text('category'), $groups, $rowid));
}
$section->addInput(new Form_Input(
	'aliasname',
	'*' . pfb_text('feed.name.label'),
	'text',
	$pconfig['aliasname']
))->setHelp(pfb_text_html('group.name.help', array('count' => $gtype === 'dnsbl' ? 128 : 24))
	. ($gtype === 'dnsbl' ? '' : '<div class="infoblock">' . pfb_text_html('group.name.help.prefix') . '<br />' . pfb_text_html('group.name.help.suffix') . '</div>'));

$section->addInput(new Form_Input(
	'description',
	pfb_text('group.description.label'),
	'text',
	$pconfig['description']
));

$section->addInput(new Form_StaticText(
	pfb_text('common.links'),
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.aliases') . '</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.rules') . '</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.logs') . '</a></small>'
));
$form->add($section);

// The entries of the group
$with = array('feeds' => array_column(array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'is_array'), NULL, 'id'), 'catalog' => pfb_catalog_feeds($gtype),
	'scripts' => $gtype === 'dnsbl' ? array('pre' => array(), 'post' => array()) : pfb_list_script_options('ip', pfb_list_scripts_core(), $rows),
	'providers' => $gtype === 'dnsbl' ? pfb_category_providers() : array(),
	'countries' => preg_grep('/^country\|/', array_column($rows, 'value')) === array() ? array() : pfb_geoip_countries());
$scripts_shown = $with['scripts'] !== array('pre' => array(), 'post' => array());

$table = '<table class="table table-striped table-condensed" id="pfb_entries"><thead><tr><th>' . pfb_text_html('feed.name.label') . '</th><th>' . pfb_text_html('feeds.kind.label') . '</th><th>'
	. pfb_text_html('group.state.label') . '</th>' . ($gtype === 'dnsbl' ? '<th>' . pfb_text_html('group.action.label') . '</th>' : '')
	. ($scripts_shown ? '<th class="pfb-entry-script">' . pfb_text_html('feed.script.pre') . '</th><th class="pfb-entry-script">' . pfb_text_html('feed.script.post') . '</th>' : '') . '<th></th>' . ($pconfig['sort'] === 'sort' ? '' : '<th></th>') . '</tr></thead><tbody>';	// the last one for the controls that move a row
foreach (array_values($rows) as $n => $row) {
	$table .= pfb_group_row_html($gtype, (string) $n, $row, $with);
}
$table .= '</tbody></table>';
foreach (array('pfb_entry_plain' => FALSE, 'pfb_entry_named' => TRUE) as $id => $named) {
	$table .= "<template id=\"{$id}\">" . pfb_group_row_html($gtype, 'N', PFB_ENTRY_ROW, $with, $named) . '</template>';
}

$section = new Form_Section(pfb_text('group.section.entries'), 'groupentries');
$help = $gtype === 'dnsbl' ? '<p>' . pfb_text_html('group.help.permit') . '</p><p>' . pfb_text_html('group.help.no_aaaa') . '</p>'
	: '<p>' . pfb_text_html('group.help.alias') . '</p><ul><li>' . pfb_text_html('group.help.alias.inbound') . '</li><li>' . pfb_text_html('group.help.alias.outbound') . '</li><li>'
		. pfb_text_html('group.help.alias.both') . '</li></ul>' . ($scripts_shown ? '<dl class="dl-horizontal">' . pfb_category_script_help('ip')['guide'] . '</dl>' : '');
$group = new Form_Group(NULL);
$group->addClass('pfb-entries-group');
$group->add(new Form_StaticText(NULL, '<div class="table-responsive">' . $table . '</div><div class="pfb-entries-actions clearfix">'
	. '<button type="button" class="btn btn-sm btn-default pull-right" id="enableall"><i class="fa-solid fa-toggle-on icon-embed-btn" aria-hidden="true"></i>' . pfb_text_html('group.enable_all') . '</button>'
	. '<button type="button" class="btn btn-sm btn-success" id="addsource" aria-expanded="false" aria-controls="pfb_add_panel"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i>' . pfb_text_html('group.add.button') . '</button>'
	. '<div class="infoblock"><p>' . pfb_text_html('group.help.entries') . '</p>' . $help . '</div>' . pfb_group_add_panel($gtype) . '</div>'));
$section->add($group);
$form->add($section);

// Print Customization section
if ($gtype !== 'dnsbl') {
	$action_txt = pfb_text_html('common.default', array('value' => pfb_text('common.disabled'))) . '
			<br />' . pfb_text_html('group.action.help.order') . '
			<br />' . pfb_text_html('rules.guidelines') . '
			<div class="infoblock alert-info clearfix">
				<dl>
					<dt><strong>' . pfb_text_html('common.disabled') . '</strong></dt><dd>' . pfb_text_html('rules.action.help.disabled') . '</dd>
					<dt>' . pfb_text_html('rules.action.help.automatic.label') . '</dt><dd>' . pfb_text_html('group.action.help.deny') . '
						' . pfb_text_html('group.action.help.permit') . '
						' . pfb_text_html('group.action.help.match') . '</dd>
					<dt>' . pfb_text_html('rules.action.help.alias.label') . '</dt><dd>'
						. pfb_text_html('group.action.help.alias', array(), array('link' => '<a href="/firewall_aliases.php">' . pfb_text_html('group.action.help.alias.link') . '</a>')) . '</dd>
					<dt><strong>' . pfb_text_html('rules.action.exempt') . '</strong></dt><dd>' . pfb_text_html('group.action.help.exempt') . '
						' . pfb_text_html('group.action.help.exempt.ranges') . '</dd>
				</dl>
				<p>' . pfb_text_html('rules.action.help.description') . '</p>
			</div>';
}
else {
	$action_txt = pfb_text_html('common.default', array('value' => pfb_text('common.disabled'))) . '<br />' . pfb_text_html('group.action.help.dnsbl');
}

$section = new Form_Section(pfb_text('group.section.settings'));
$section->addInput(new Form_Select(
	'action',
	pfb_text('group.action.label'),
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
		pfb_text('rules.logging.label'),
		$pconfig['aliaslog'],
		$choices['aliaslog']
	))->setHelp(pfb_text_html('common.default', array('value' => pfb_text('common.enabled'))) . '<br />' . pfb_text_html('rules.logging.help') . '<br />'
		. pfb_text_html('rules.logging.help.global'))
	  ->setAttribute('style', 'width: auto');

	$section->addInput(new Form_Select(
		'stateremoval',
		pfb_text('group.states.label'),
		$pconfig['stateremoval'],
		$choices['stateremoval']
	))->setHelp(pfb_text_html('common.default', ['value' => pfb_text('common.enabled')]) . '<br />' . pfb_text_html('group.states.help'));

	$form->add($section);

	// Print Advanced Firewall Rule Settings (Inbound and Outbound) section
	foreach (array(
		'in' => array(
			'title' => pfb_text('rules.advanced.in.title'),
			'help' => pfb_text_html('group.advanced.in.help'),
			'invert' => pfb_text('rules.advanced.in.invert.label'),
			'invert_help' => pfb_text_html('rules.advanced.in.invert.help'),
			'address' => pfb_text('rules.advanced.in.address.label'),
			'address_help' => pfb_text_html('rules.advanced.in.address.help.invert'),
			'protocol_help' => pfb_text_html('group.advanced.in.protocol.help'),
			'protocol_warning' => pfb_text_html('rules.advanced.in.protocol.help.warning'),
		),
		'out' => array(
			'title' => pfb_text('rules.advanced.out.title'),
			'help' => pfb_text_html('group.advanced.out.help'),
			'invert' => pfb_text('rules.advanced.out.invert.label'),
			'invert_help' => pfb_text_html('rules.advanced.out.invert.help'),
			'address' => pfb_text('rules.advanced.out.address.label'),
			'address_help' => pfb_text_html('rules.advanced.out.address.help.invert'),
			'protocol_help' => pfb_text_html('group.advanced.out.protocol.help'),
			'protocol_warning' => pfb_text_html('rules.advanced.out.protocol.help.warning'),
		),
	) as $advmode => $texts) {

		$section = new Form_Section($texts['title'], "adv{$advmode}boundsettings",
			COLLAPSIBLE | (in_array($advmode, array_column($pfb_alias_warnings, 'dir'), TRUE) ? SEC_OPEN : SEC_CLOSED));	// open where a warning leads (issue #6588)
		$section->addInput(new Form_StaticText(
			NULL,
			$texts['help']));

		$section->addInput(new Form_Checkbox(
			'autoaddrnot_' . $advmode,
			$texts['invert'],
			NULL,
			$pconfig['autoaddrnot_' . $advmode] === 'on',
			'on'
		))->setHelp($texts['invert_help']);

		$group = new Form_Group(pfb_text('rules.advanced.port.group'));
		$group->add(new Form_Checkbox(
			'autoports_' . $advmode,
			pfb_text('rules.advanced.port.group'),
			NULL,
			$pconfig['autoports_' . $advmode] === 'on',
			'on'
		))->setHelp(pfb_text_html('common.enable'))
		  ->setWidth(2);

		$group->add(new Form_Input(
			'aliasports_' . $advmode,
			pfb_text('rules.advanced.port.label'),
			'text',
			$pconfig["aliasports_{$advmode}"]
		))->setHelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=port">' . pfb_text_html('rules.advanced.aliases') . '</a><br />'
				. pfb_text_html('rules.advanced.port.help') . '<br />' . pfb_text_html('rules.advanced.port.help.name') . '<br />' . pfb_text_html('group.advanced.port.help.type'))
		  ->setWidth(8);
		$section->add($group);

		$group = new Form_Group($texts['address']);
		$group->add(new Form_Checkbox(
			'autoaddr_' . $advmode,
			$texts['address'],
			NULL,
			$pconfig["autoaddr_{$advmode}"] === 'on',
			'on'
		))->setHelp(pfb_text_html('common.enable'))->setWidth(1);

		$group->add(new Form_Checkbox(
			'autonot_' . $advmode,
			NULL,
			NULL,
			$pconfig["autonot_{$advmode}"] === 'on',
			'on'
		))->setHelp(pfb_text_html('rules.advanced.invert'))->setWidth(1);

		$group->add(new Form_Input(
			'aliasaddr_' . $advmode,
			$texts['address'],
			'text',
			$pconfig['aliasaddr_' . $advmode]
		))->sethelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=ip">' . pfb_text_html('rules.advanced.aliases') . '</a><br />'
			. pfb_text_html('rules.advanced.address.help') . '<br />'
			. $texts['address_help']
			. pfb_custom_alias_field_warning(array($gtype === 'ipv6' ? '_v6' : '_v4')))	// issue #6588
		  ->setWidth(8);
		$section->add($group);

		$group = new Form_Group(pfb_text('rules.advanced.protocol.label'));
		$group->add(new Form_Select(
			'autoproto_' . $advmode,
			NULL,
			$pconfig['autoproto_' . $advmode],
			$choices['autoproto_' . $advmode]
		))->setHelp(pfb_text_html('common.default', ['value' => pfb_text('rules.protocol.any')]) . '<br />' . $texts['protocol_help'] . '<br />'
				. '<span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . $texts['protocol_warning']);
		$section->add($group);

		$group = new Form_Group(pfb_text('rules.advanced.gateway.label'));
		$group->add(pfb_name_select(
			'agateway_' . $advmode,
			NULL,
			(string) $pconfig['agateway_' . $advmode],
			$choices['agateway_' . $advmode]
		))->setHelp(pfb_text_html('group.advanced.gateway.help'));

		$section->add($group);
		$form->add($section);
	}
}

if ($gtype === 'dnsbl') {

	$section->addInput(new Form_Select(
		'order',
		pfb_text('group.order.label'),
		$pconfig['order'],
		$choices['order']
	))->setHelp(pfb_text_html('group.order.help') . '<div class="infoblock">' . pfb_text_html('group.order.help.detail') . '</div>')
	  ->setAttribute('style', 'width: auto');

	if (($notice = pfb_dnsbl_override_notice()) !== '') {
		$section->addInput(new Form_StaticText(pfb_text('dnsbl.application_mode.label'), $notice));
	}
	$section->addInput(new Form_Select(
		'block_response',
		pfb_text('dnsbl.block_response.label'),
		$pconfig['block_response'],
		$choices['block_response']
	))->setHelp(pfb_text_html('group.block_response.help') . '<div class="infoblock">' . pfb_dnsbl_block_response_help() . '</div>')
	  ->setAttribute('style', 'width: auto');

	$section->addInput(new Form_Select(
		'block_log',
		pfb_text('dnsbl.block_log.label'),
		$pconfig['block_log'],
		$choices['block_log']
	))->setHelp(pfb_text_html('group.block_log.help'))
	  ->setAttribute('style', 'width: auto');

	$section->addInput(new Form_Checkbox(
		'filter_top1m',
		pfb_text('group.top1m.label'),
		pfb_text('common.enable'),
		$pconfig['filter_top1m'] === 'on',
		'on'
	))->setHelp(pfb_text_html('group.top1m.help') . '<div class="infoblock">' . pfb_text_html('group.top1m.help.detail') . '</div>');

	$form->add($section);
}

if ($gtype === 'ipv4') {
	$section = new Form_Section(pfb_text('group.section.advanced'), 'advancedtunable', COLLAPSIBLE|SEC_CLOSED);
	$section->addInput(new Form_StaticText(
		NULL,
		pfb_text_html('group.section.advanced.help'))
	);
	$section->addInput(new Form_Select(
		'suppression_cidr',
		pfb_text('ip.cidr_limit.label'),
		$pconfig['suppression_cidr'],
		$choices['suppression_cidr']
	))->setHelp(pfb_text_html('group.cidr_limit.help') . '<br />'
		. pfb_text_html('group.cidr_limit.help.default'))
	  ->setAttribute('style', 'width: auto');
	$form->add($section);
}
print($form);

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
		pfb_reorder_init('#pfb_entries > tbody', '.pfb-entry', null, <?=config_path_enabled('system/webgui', 'roworderdragging') ? 'false' : 'true'?>, <?=$json(pfb_reorder_texts())?>);
<?php } ?>
	}
	function add(item) {
		const row = pfb_group_entry_add(document, item);
		reorder();
		pfb_chg_state_bkgd();
		row.scrollIntoView({block: 'nearest'});
	}
	const panel = $('#pfb_add_panel');
	function choose(kind) {
		panel.find('[data-add]').each(function() {
			const on = $(this).data('add') === kind;
			$(this).toggleClass('btn-primary', on).toggleClass('btn-default', !on).attr('aria-pressed', on);
		});
		panel.find('[data-kind]').each(function() { this.hidden = $(this).data('kind') !== kind; });
	}
	function open(on) {
		panel.prop('hidden', !on);
		$('#addsource').attr('aria-expanded', on);
		(on ? panel.find('[aria-pressed=true]') : $('#addsource')).trigger('focus');
	}
	choose(panel.find('[data-add]').first().data('add'));
	panel.on('click', '[data-add]', function() { choose($(this).data('add')); });
	$('#addsource').click(function() { open(panel.prop('hidden')); });
	$('#pfb_add_close').click(function() { open(false); });
	panel.on('keydown', 'input', function(event) {
		if (event.key === 'Enter') {	// chooses an entry or adds the new list, and does not save the group
			event.preventDefault();
			if (this.id === 'pfb_new_name') { $('#pfb_new_add').click(); }
		}
	});
	panel.find('input[type=search]').each(function() {
		const menu = $(this).autocomplete({
			minLength: 0,
			delay: 200,
			classes: {'ui-autocomplete': 'pfb-add-menu'},
			source: <?=$json("/pfblockerng/pfblockerng_category_edit.php?type={$gtype}&kind=")?> + $(this).closest('[data-kind]').data('kind'),
			select: function(event, ui) {
				event.preventDefault();
				this.value = '';
				add(ui.item);
			},
			focus: function(event) { event.preventDefault(); }	// or the arrow keys put the entry's ID in the field
		}).on('focus', function() {
			$(this).autocomplete('search');
		}).on('input', function() {	// or Enter could add an entry that was found for an older text
			$(this).autocomplete('close');
		}).autocomplete('instance');
		menu._resizeMenu = function() { this.menu.element.outerWidth(this.element.outerWidth()); };	// or a long line makes it wider than a phone
		menu._renderItem = function(list, item) {
			const about = $('<span>').append($('<b>').text(item.title || item.name));
			(item.notes || []).forEach(function(html) { about.append(' ', $('<small>').append('[', $.parseHTML(html), ']')); });
			if (item.warning) {
				about.append(' ', $('<small class="text-danger">').text(item.warning));
			}
			const line = $('<div>').append(about, ' ', $('<span class="label label-default">').text(item.tag || item.kind));
			return $('<li>').attr('aria-label', line.text()).append(line).appendTo(list);
		};
	});
	function syncContent() {
		panel.find('[data-content]').each(function() { this.hidden = $(this).data('content') !== $('#pfb_new_content').val(); });
	}
	$('#pfb_new_content').on('change', syncContent);
	syncContent();
	function say(errors) {
		$('#pfb_new_errors').prop('hidden', errors.length === 0).empty().append(errors.map(function(error) { return $('<div>').text(error); }));
	}
	panel.closest('form').on('submit', function(event) {
		if ($('#pfb_new_text').val().trim() !== '') {	// the save would lose what the user typed
			event.preventDefault();
			choose('new');
			open(true);
			say([<?=$json(pfb_text('group.add.error.pending', array('button' => pfb_text('group.add.submit'))))?>]);
			$('#pfb_new_text').trigger('focus');
		}
	});
	$('#pfb_new_add').click(function() {
		const from = document.activeElement;	// the button, or the name when Enter there did it
		const fields = $('#pfb_new_name, #pfb_new_content, #pfb_new_text, #pfb_new_add');
		$.ajax({type: 'POST', url: <?=$json("/pfblockerng/pfblockerng_category_edit.php?type={$gtype}")?>, dataType: 'json',
			data: {newlist: 1, name: $('#pfb_new_name').val(), text: $('#pfb_new_text').val(), contentkind: $('#pfb_new_content').val()},
			beforeSend: function() { fields.prop('disabled', true); }	// the answer is for what was sent, and clears it
		}).done(function(checked) {
			say(checked.errors);
			if (checked.item) {
				add(checked.item);
				$('#pfb_new_name, #pfb_new_text').val('');
			}
		}).fail(function() {
			say([<?=$json(pfb_text('group.add.error.failed'))?>]);
		}).always(function() {
			fields.prop('disabled', false);
			if ([from, document.body].includes(document.activeElement)) {	// what is disabled loses the focus; the user may have gone on elsewhere
				($('#pfb_new_text').val() === '' ? $('#pfb_new_name')[0] : from).focus({preventScroll: true});
			}
		});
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
.form-group:has(#pfb_add_to) > label { overflow-wrap: anywhere; }	/* a feed's name has no space to break at */
#pfb_add_to .dropdown-menu { max-height: 60vh; overflow-y: auto; }
#pfb_entries:not(:has(select[name^=script_])) .pfb-entry-script { display: none; }	/* only a country or an AS number has scripts here */
.pfb-entries-group > label { display: none; }
.pfb-entries-group > div { width: 100%; }
.pfb-entries-actions { margin: 10px 0; }
.pfb-entries-actions > [class^="infoblock"] { clear: both; }
.pfb-entries-group:not(:has([name^=state-] > option[value=Disabled]:checked)) #enableall { display: none; }	/* every entry is on */
#pfb_add_panel [hidden], #pfb_add_panel[hidden] { display: none; }
#pfb_add_panel { border-left: 3px solid #5cb85c; clear: both; margin: 10px 0; padding: 12px; }
.pfb-add-head, .pfb-add-foot { align-items: center; display: flex; flex-wrap: wrap; gap: 8px; justify-content: space-between; }
.pfb-add-kinds { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0; }
.pfb-add-row { display: flex; gap: 10px; }
.pfb-add-row > :first-child { flex: 1; }
#pfb_add_panel .pfb-add-kinds > .btn { margin: 0; }
.pfb-add-field { margin-bottom: 10px; }
#pfb_add_panel .form-control { max-width: none; width: 100%; }
#pfb_add_panel .help-block { margin-bottom: 10px; }
#pfb_new_editor > i { font-size: inherit; }
#pfb_add_panel label { font-weight: bold; }
#pfb_new_text { font-family: monospace; resize: vertical; }
.pfb-add-menu { max-height: 50vh; overflow-x: hidden; overflow-y: auto; }
.pfb-add-menu .ui-menu-item > div { align-items: baseline; display: flex; gap: 8px; justify-content: space-between; }
.pfb-add-menu .ui-menu-item > div > :first-child { min-width: 0; overflow-wrap: anywhere; }
.pfb-add-menu small { display: inline-block; }	/* what stands in brackets goes to the next line as a whole */
#pfb_entries > tbody > tr:not(.pfb-entry) { display: none; }	/* pfSense puts an empty row in an empty table */
#pfb_entries .form-control { min-width: 8em; }	/* or a full table squeezes them until their text is gone */
@media (max-width: 767px) {	/* a phone: the name with its kind below, the lists beside them, and the icons at the right */
	#pfb_entries, #pfb_entries > tbody { display: block; }
	#pfb_entries > thead, #pfb_entries .pfb-entry-script:empty { display: none; }
	#pfb_entries .pfb-entry { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; border-top: 1px solid rgba(127, 127, 127, 0.25); }
	#pfb_entries .pfb-entry > td { border: 0; }
	#pfb_entries .pfb-entry > :first-child, #pfb_entries .pfb-entry-kind { white-space: normal; overflow-wrap: anywhere; }
	#pfb_entries .pfb-entry-kind { grid-area: 2 / 1; }
	#pfb_entries td:has([name^=action-]) { grid-area: 2 / 2; }
	#pfb_entries td:has(.pfb-entry-remove) { grid-area: 1 / 3; text-align: right; }
	#pfb_entries .pfb-reorder-ctl { grid-area: 2 / 3; }
	#pfb_entries td:has([name^=script_pre-]) { grid-area: 3 / 1; }
	#pfb_entries td:has([name^=script_post-]) { grid-area: 3 / 2 / 4 / 4; }
	.pfb-add-kinds { display: grid; grid-template-columns: 1fr 1fr; }
	.pfb-add-kinds > .btn { min-height: 36px; white-space: normal; }
	.pfb-add-kinds > .btn:last-child:nth-child(odd) { grid-column: 1 / -1; }
	.pfb-add-row { display: block; }
	#pfb_new_add { min-height: 36px; width: 100%; }
	#pfb_entries .pfb-entry-script::before { content: attr(data-label); display: block; font-weight: bold; }
}
</style>
<?=pfb_category_edit_js_asset_render()?>
<?php include('foot.inc');?>
