<?php
/*
 * pfblockerng_group_policies.php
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

// DNS > Group Policies (issue #1621): what DNSBL decides for the clients of User Groups, in order, above Baseline.

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

$input_errors = array();
$act = in_array($_REQUEST['act'] ?? '', array('policy', 'baseline'), TRUE) ? $_REQUEST['act'] : '';
$loaded = is_string($_REQUEST['id'] ?? NULL) ? $_REQUEST['id'] : '';
$posted = NULL;
$done = NULL;
if ($act === 'baseline' && !pfb_policy_layers()) {
	$input_errors[] = pfb_policy_clients_fault() ?? pfb_text('policy.baseline.error.no_policy');
	$act = '';
}

if ($_POST && isset($_POST['save']) && $act !== '') {
	$posted = array_diff_key($_POST, array('__csrf_magic' => '', 'save' => '', 'act' => ''));
	$input_errors = $act === 'policy' ? pfb_policy_save($posted) : pfb_policy_baseline_save($posted);
	if (!$input_errors) {
		$done = $act === 'policy' ? pfb_text('policy.saved.policy', ['name' => pfb_sanitize_text($posted['name'])]) : pfb_text('policy.baseline.saved');
	}
	$loaded = pfb_policy_form_loaded($posted, $input_errors);
} elseif ($_POST && (isset($_POST['delete']) || isset($_POST['move']))) {
	$act = '';
	$refused = isset($_POST['delete']) ? pfb_policy_delete('policies', $loaded) : pfb_policy_move($loaded, $_POST['move'] === 'up' ? -1 : 1);
	if ($refused === NULL) {
		$done = isset($_POST['delete']) ? pfb_text('policy.deleted.policy') : pfb_text('policy.order.saved');
	} else {
		$input_errors[] = $refused;
	}
}
if ($done !== NULL) {
	header('Location: ' . pfb_policy_done_url(PFB_GROUP_POLICIES_PAGE, $done));
	exit;
}

$clients = pfb_core_policy_clients_settings();
if (!$input_errors && ($fault = pfb_policy_clients_fault()) !== NULL) {
	$input_errors[] = $fault;
}
$entry = array_column($clients['policies'], NULL, 'id')[$loaded] ?? NULL;
if ($act === 'policy' && $posted === NULL && $loaded !== '' && $entry === NULL) {
	$input_errors[] = pfb_policy_not_found('policies');
	$act = '';
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.dns'), pfb_text('tab.group_policies'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', $act !== '' ? PFB_GROUP_POLICIES_PAGE : '@self');
if ($act !== '') {
	$pgtitle[] = $act === 'policy' ? pfb_text('common.edit') : pfb_text('policy.baseline.name');
	$pglinks[] = '@self';
}
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}
pfb_policy_display_tabs('policies');
if (is_string($_GET['savemsg'] ?? NULL) && !$input_errors) {
	print_info_box(htmlspecialchars($_GET['savemsg']), 'success');
}

$group_names = array_column($clients['userGroups'], 'name', 'id');
$dnsbl_groups = pfb_policy_dnsbl_groups();
$baseline = pfb_policy_baseline_groups($clients);

if ($act === '') {
	$alias_names = pfb_policy_alias_names();
	$last = count($clients['policies']) - 1;
	$layers = pfb_policy_layers();
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=pfb_text_html('tab.group_policies')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed" id="policies">
			<thead><tr>
				<th><?=pfb_text_html('policy.column.order')?></th>
				<th><?=pfb_text_html('policy.column.state')?></th>
				<th><?=pfb_text_html('policy.name.label')?></th>
				<th><?=pfb_text_html('policy.user_groups.label')?></th>
				<th><?=pfb_text_html('policy.schedule.label')?></th>
				<th><?=pfb_text_html('policy.column.decides_by')?></th>
				<th><?=pfb_text_html('common.actions')?></th>
			</tr></thead>
			<tbody>
<?php
	foreach ($clients['policies'] as $i => $policy) {
		$missing = pfb_policy_missing($policy, $clients, $alias_names, $dnsbl_groups);
		$moves = pfb_row_icon('fa-arrow-up', $i > 0 ? pfb_text_html('policy.move.up.aria', ['name' => $policy['name']]) : '', 'name="move" value="up"')
			. pfb_row_icon('fa-arrow-down', $i < $last ? pfb_text_html('policy.move.down.aria', ['name' => $policy['name']]) : '', 'name="move" value="down"');
?>
				<tr>
					<td><?=$i + 1?></td>
					<td><?=$policy['enabled'] ? pfb_text_html('common.enabled') : pfb_text_html('common.disabled')?><?=$missing ? '<div class="text-danger">' . pfb_text_html('policy.state.not_applied') . '<ul><li>' . implode('</li><li>', array_map('htmlspecialchars', $missing)) . '</li></ul></div>' : ''?></td>
					<td><?=htmlspecialchars($policy['name'])?><?=$policy['description'] === '' ? '' : '<br /><small>' . htmlspecialchars($policy['description']) . '</small>'?></td>
					<td><?=implode('<br />', array_map(static fn(array $g): string => htmlspecialchars($group_names[$g['group']] ?? $g['group']), $policy['userGroups']))?></td>
					<td><?=$policy['schedule'] === '' ? pfb_text_html('policy.schedule.always') : htmlspecialchars($policy['schedule'])?></td>
					<td><?=implode('<br />', array_map('htmlspecialchars', pfb_policy_summary($policy)))?></td>
					<td><?=pfb_policy_row_buttons(PFB_GROUP_POLICIES_PAGE, 'policy', 'policies', $policy['id'], $policy['name'], $moves)?></td>
				</tr>
<?php
	}
	if ($layers) {
?>
				<tr id="baseline">
					<td><?=pfb_text_html('policy.order.last')?></td>
					<td><?=pfb_text_html('common.enabled')?></td>
					<td><strong><?=pfb_text_html('policy.baseline.name')?></strong></td>
					<td><?=pfb_text_html('policy.baseline.clients')?></td>
					<td><?=pfb_text_html('policy.schedule.always')?></td>
					<td><?=pfb_text_html('policy.summary', ['setting' => pfb_text('policy.dnsbl_groups.label'), 'value' => ($used = array_filter($baseline['used'], static fn(string $g): bool => $dnsbl_groups[$g])) === array() ? pfb_text('policy.none') : implode(', ', $used)])?><br /><?=pfb_text_html('policy.baseline.decides_by.settings')?></td>
					<td class="text-nowrap"><?=pfb_row_icon() . pfb_row_icon() . pfb_row_icon('fa-pencil', pfb_text_html('policy.baseline.edit.aria'), 'href="' . PFB_GROUP_POLICIES_PAGE . '?act=baseline"') . pfb_row_icon()?></td>
				</tr>
<?php
	} elseif (pfb_policy_clients_fault() === NULL) {
?>
				<tr><td colspan="7"><?=pfb_text_html('policy.list.empty')?></td></tr>
<?php
	}
?>
			</tbody>
		</table>
	</div>
</div>
<nav class="action-buttons">
<?php
	if ($group_names) {
?>
	<a class="btn btn-success btn-sm" id="addpolicy" href="<?=PFB_GROUP_POLICIES_PAGE?>?act=policy"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('common.add')?></a>
<?php
	} else {
?>
	<a class="btn btn-success btn-sm" id="addgroup" href="<?=PFB_USER_GROUPS_PAGE?>?act=group"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('policy.user_group.add_first')?></a>
<?php
	}
?>
</nav>
<div class="infoblock">
<?php
	print_info_box('<p>' . pfb_text_html('policy.intro') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('policy.order.strength') . '<ol>'
		. '<li>' . pfb_text_html('policy.order.strength.own') . '</li>'
		. '<li>' . pfb_text_html('policy.order.strength.settings') . '</li>'
		. '<li>' . pfb_text_html('policy.order.strength.feeds') . '</li>'
		. '</ol></li>'
		. '<li>' . pfb_text_html('policy.order.same_strength') . '</li>'
		. '<li>' . pfb_text_html('policy.order.safesearch') . '</li>'
		. '<li>' . pfb_text_html('policy.order.one_policy') . '</li>'
		. ($layers ? '<li>' . pfb_text_html('policy.order.baseline') . '</li>' : '')
		. '<li>' . pfb_text_html('policy.order.zero_trust') . '</li>'
		. '<li>' . pfb_text_html('policy.order.firewall_rules') . '</li>'
		. '</ul>', 'info', FALSE);
?>
</div>
<?php
	include('foot.inc');
	exit;
}

$form = new Form(pfb_text('common.save'));
$form->setAttribute('novalidate', 'novalidate');	// a browser refuses a hidden field without a word; the save names it
$form->addGlobal(new Form_Input('act', 'act', 'hidden', $act));
// The names selected in a list: as posted after an error, else as stored. What is selected stays an option when it is gone
$picked = static fn(string $field, array $stored, string $key = 'group'): array => $posted !== NULL ? array_filter((array) ($posted[$field] ?? array()), 'is_string') : array_column($stored, $key);
$group_options = static function (array $selected, bool $all = FALSE) use ($dnsbl_groups): array {
	$options = array();
	foreach ($dnsbl_groups + array_fill_keys($selected, FALSE) as $name => $on) {
		if ($on || $all || in_array((string) $name, $selected, TRUE)) {
			$options[$name] = $on ? (string) $name : (isset($dnsbl_groups[$name]) ? pfb_text('policy.groups.option.disabled', array('group' => (string) $name)) : pfb_text('policy.choice.missing', ['name' => $name]));
		}
	}
	return $options;
};

// which version of the stored settings this form was opened on
$form->addGlobal(new Form_Input('seen', 'seen', 'hidden', $posted !== NULL ? (is_string($posted['seen'] ?? NULL) ? $posted['seen'] : '') : pfb_policy_seen($act === 'baseline' ? $baseline : $entry ?? array())));
if ($act === 'baseline') {
	$selected = $posted !== NULL ? $picked('dnsblGroups', array()) : $baseline['used'];
	$section = new Form_Section(pfb_text('policy.baseline.name'));
	$section->addInput(new Form_StaticText(pfb_text('policy.settings.label'), pfb_text_html('policy.baseline.settings')
		. '<ul><li><a href="/pfblockerng/pfblockerng_dnsbl.php">' . pfb_text_html('tab.dnsbl') . '</a></li>'
		. '<li><a href="/pfblockerng/pfblockerng_blacklist.php">' . pfb_text_html('tab.dnsbl_category') . '</a></li><li><a href="/pfblockerng/pfblockerng_safesearch.php">' . pfb_text_html('tab.dnsbl_safesearch') . '</a></li></ul>'));
	$section->addInput(pfb_name_select('dnsblGroups', pfb_text('policy.dnsbl_groups.label'), $selected, $group_options($selected, TRUE)))
		->setHelp(pfb_text_html('policy.baseline.groups.help', array(), array(
			'groups' => '<a href="/pfblockerng/pfblockerng_category.php?type=dnsbl">' . pfb_text_html('tab.dnsbl_groups') . '</a>'
		)) . '<div class="infoblock">' . pfb_text_html('policy.baseline.groups.help.select') . '</div>');
	$form->add($section);
	print($form);
	include('foot.inc');
	exit;
}

// The fields: as posted after an error, else as the policy is stored, else a new one's
$features = pfb_policy_features();
$stored = $entry ?? array('enabled' => TRUE, 'idnBlockMalicious' => TRUE, 'top1mCount' => 1000, 'blockResponse' => 'null', 'logBlocks' => TRUE) + array_fill_keys(array_keys($features), 'fallthrough');
$value = static fn(string $field): string => $posted === NULL ? (string) ($stored[$field] ?? '') : (is_string($posted[$field] ?? NULL) ? $posted[$field] : '');
$on = static fn(string $field): bool => $posted === NULL ? !empty($stored[$field]) : isset($posted[$field]);
$labels = pfb_policy_labels();
$label = static fn(string $field): string => $labels[$field];
$check = static fn(string $field, string $text): Form_Checkbox => new Form_Checkbox($field, $label($field), $text, $on($field), 'on');
$feature = static fn(string $field): Form_Select => new Form_Select($field, $label($field), $value($field), $features[$field]);
$lines = static function (string $field) use ($posted, $stored, $value, $label): Form_Textarea {
	$key = pfb_core_policy_content_fields()[$field][2][0];
	return (new Form_Textarea($field, $label($field), $posted !== NULL ? $value($field) : implode("\n", array_column($stored[$field] ?? array(), $key))))->setAttribute('wrap', 'off');
};
$form->addGlobal(new Form_Input('loaded', 'loaded', 'hidden', $loaded));

$section = new Form_Section(pfb_text('policy.title'));
$section->addInput($check('enabled', pfb_text('policy.enabled.option')));
$section->addInput(new Form_Input('name', '*' . $label('name'), 'text', $value('name'), array('maxlength' => '128')));
$section->addInput(new Form_Input('description', pfb_text('policy.description.label'), 'text', $value('description')));
$selected = $picked('userGroups', $stored['userGroups'] ?? array());
foreach (array_diff($selected, array_keys($group_names)) as $gone) {
	$group_names[$gone] = pfb_text('policy.choice.missing', ['name' => $gone]);
}
$section->addInput(pfb_name_select('userGroups', '*' . $label('userGroups'), $selected, $group_names))
	->setHelp(pfb_text_html('policy.user_groups.help', [], ['user_groups' => '<a href="' . PFB_USER_GROUPS_PAGE . '">' . pfb_text_html('tab.user_groups') . '</a>']));
$schedules = array_keys((array) pfb_core_client_policy_schedules());
$schedule = $value('schedule');
$schedule_options = array('' => pfb_text('policy.schedule.always')) + array_combine($schedules, $schedules);
if (!isset($schedule_options[$schedule])) {
	$schedule_options[$schedule] = pfb_text('policy.choice.missing', ['name' => $schedule]);
}
$section->addInput(pfb_name_select('schedule', $label('schedule'), $schedule, $schedule_options))
	->setHelp(pfb_text_html('policy.schedule.help', [], ['schedules' => '<a href="/firewall_schedule.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('policy.schedule.help.link') . '</a>'])
		. '<div class="infoblock">' . pfb_text_html('policy.schedule.help.gone') . '</div>');
$section->addInput($check('bypassAll', pfb_text('policy.bypass_all.option')))
	->setHelp(pfb_text_html('policy.bypass_all.help'));
$form->add($section);

$section = new Form_Section(pfb_text('policy.dnsbl_groups.label'));
$section->addClass('decides');
$selected = $picked('dnsblGroups', $stored['dnsblGroups'] ?? array());
$section->addInput(pfb_name_select('dnsblGroups', $label('dnsblGroups'), $selected, $group_options($selected)))
	->setHelp(pfb_text_html('policy.groups.help') . '<div class="infoblock"><p>' . pfb_text_html('policy.groups.help.own', array(), array(
		'groups' => '<a href="/pfblockerng/pfblockerng_category.php?type=dnsbl">' . pfb_text_html('tab.dnsbl_groups') . '</a>'
	)) . '</p>'
		. '<p>' . pfb_text_html('policy.groups.help.policies_alone') . '</p>'
		. '<p>' . pfb_text_html('policy.groups.help.first_policy') . '</p>'
		. '<ol>'
		. '<li>' . pfb_text_html('policy.groups.help.first_policy.enable') . '</li>'
		. '<li>' . pfb_text_html('policy.groups.help.first_policy.select') . '</li>'
		. '<li>' . pfb_text_html('policy.groups.help.first_policy.clear') . '</li>'
		. '<li>' . pfb_text_html('policy.groups.help.first_policy.feeds') . '</li>'
		. '</ol>'
		. '<p>' . pfb_text_html('policy.groups.help.first_policy.reason') . '</p></div>');
$form->add($section);

$section = new Form_Section(pfb_text('policy.features.title'));
$section->addClass('decides');
$section->addInput(new Form_StaticText(pfb_text('policy.settings.label'), pfb_text_html('policy.features.help.fallthrough')
	. '<div class="infoblock"><ul><li>' . pfb_text_html('policy.features.help.on') . '</li>'
	. '<li>' . pfb_text_html('policy.features.help.off') . '</li></ul>'
	. '<p>' . pfb_text_html('policy.features.help.baseline') . '</p></div>'));
$section->addInput($feature('tldWildcard'))
	->setHelp(pfb_text_html('policy.tld_wildcard.help')
		. '<div class="infoblock">' . pfb_text_html('policy.tld_wildcard.help.detail') . '</div>');
$section->addInput($lines('tldExclusions'))->setHelp(pfb_text_html('policy.tld_exclusions.help', ['setting' => $label('tldWildcard')])
	. '<div class="infoblock">' . pfb_text_html('dnsbl.tld_exclusions.help.adblock.own_domain') . '</div>');
$section->addInput($feature('tldAllow'))
	->setHelp(pfb_text_html('policy.tld_allow.help')
		. '<div class="infoblock">' . pfb_text_html('policy.tld_allow.help.psl') . '</div>');
$section->addInput($lines('tldAllowList'))->setHelp(pfb_text_html('policy.tld_allow_list.help'));
$section->addInput($feature('top1m'))
	->setHelp(pfb_text_html('policy.top1m.help')
		. '<div class="infoblock">' . pfb_text_html('policy.top1m.help.detail', ['tld_allow' => $label('tldAllow'), 'idn_mode' => $label('idnMode')]) . '</div>');
$section->addInput(new Form_Input('top1mCount', $label('top1mCount'), 'number', $value('top1mCount'), array('min' => '1', 'max' => '1000000')));
$section->addInput($lines('top1mInclusions'))->setHelp(pfb_text_html('policy.top1m_inclusions.help'));
$section->addInput($feature('idnMode'))->setHelp(pfb_text_html('policy.idn_mode.help'));
$section->addInput($check('idnBlockMalicious', pfb_text('policy.idn_block_malicious.option')));
$section->addInput($check('idnEscalateSuspicious', pfb_text('policy.idn_escalate_suspicious.option')));
$section->addInput($feature('cnameValidation'))->setHelp(pfb_text_html('policy.cname_validation.help'));
$section->addInput($feature('noAaaa'))->setHelp(pfb_text_html('policy.no_aaaa.help'));
$section->addInput($feature('safeSearch'))->setHelp(pfb_text_html('policy.safe_search.help'));
$section->addInput($feature('safeSearchYoutube'));
$section->addInput($feature('safeSearchDoh'))->setHelp(pfb_text_html('policy.safe_search_doh.help'));
$servers = $picked('safeSearchDohList', $stored['safeSearchDohList'] ?? array(), 'host');
$server_options = array_unique(array_merge(pfb_policy_doh_servers(), $servers));
$section->addInput(new Form_Select('safeSearchDohList', $label('safeSearchDohList'), $servers, array_combine($server_options, $server_options), TRUE))
	->setAttribute('size', '10')
	->setHelp(pfb_text_html('policy.safe_search_doh_list.help'));
$form->add($section);

// issue #6583: a section of its own, as these two are for every feature above
$section = new Form_Section(pfb_text('policy.block.title'));
$section->addClass('decides');
$section->addInput(new Form_Select('blockResponse', $label('blockResponse'), $value('blockResponse'), pfb_dnsbl_block_response_labels()))
	->setHelp(pfb_text_html('policy.block_response.help') . '<div class="infoblock">' . pfb_dnsbl_block_response_help() . '<p>' . pfb_text_html('policy.block_response.help.exceptions') . '</p></div>');
$section->addInput($check('logBlocks', pfb_text('common.enable')))
	->setHelp(pfb_text_html('policy.block_log.help'));
$form->add($section);

// issue #5744
$zta_link = '<a href="/pfblockerng/pfblockerng_dnsbl.php#dnsbl_zta">' . pfb_text_html('tab.dnsbl') . '</a>';
$section = new Form_Section(pfb_text('policy.zta.title'));
$section->addClass('decides');
$section->addInput($feature('ztaMode'))
	->setHelp(pfb_text_html('policy.zta_mode.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('policy.zta_mode.help.fallthrough', [], ['dnsbl' => $zta_link]) . '</li>'
		. '<li>' . pfb_text_html('policy.zta_mode.help.off') . '</li>'
		. '<li>' . pfb_text_html('policy.zta_mode.help.other') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('policy.zta_mode.help.interfaces', [], [
			'dns_general' => '<a href="/pfblockerng/pfblockerng_dns_general.php">' . pfb_text_html('pending.page.dns_general') . '</a>'
		]) . '</p>'
		. '<p>' . pfb_text_html('policy.zta_mode.help.ipv6') . '</p></div>');
$alias = $value('ztaExempt');
$aliases = pfb_policy_alias_names();
$alias_options = array('' => pfb_text('policy.none')) + array_combine($aliases, $aliases);
$alias_options[$alias] ??= pfb_text('policy.choice.missing', ['name' => $alias]);
$section->addInput(pfb_name_select('ztaExempt', $label('ztaExempt'), $alias, $alias_options))
	->setHelp(pfb_text_html('policy.zta_exempt.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('policy.zta_exempt.help.baseline', [], ['dnsbl' => $zta_link]) . '</li>'
		. '<li>' . pfb_text_html('policy.zta_exempt.help.gone') . '</li>'
		. '</ul></div>');
$form->add($section);
print($form);
?>
<script type="text/javascript">
//<![CDATA[
events.push(function() {
	const decides = $('.decides');
	const bypass = $('#bypassAll');
	const features = decides.find('select').filter((i, field) => $(field).find('option[value="fallthrough"]').length > 0);
	const filled = function() {
		return decides.find('textarea, select[multiple], #ztaExempt').toArray().some((field) => $(field).val().length > 0)
			|| features.toArray().some((field) => $(field).val() !== 'fallthrough');
	};
	bypass.on('change', function() {
		if (bypass.is(':checked') && filled()) {
			if (!confirm(<?=json_encode(pfb_text('policy.bypass_all.confirm'), JSON_HEX_TAG | JSON_HEX_AMP)?>)) {
				bypass.prop('checked', false);
				return;
			}
			decides.find('textarea, #ztaExempt').val('');
			decides.find('select[multiple]').val([]);
			features.val('fallthrough').trigger('change');
		}
		decides.toggle(!bypass.is(':checked'));
	});
	const refused = <?=json_encode((bool) $input_errors)?>; // an error may name any setting, so all are there
	decides.toggle(!bypass.is(':checked') || filled() || refused);

	// issue #6703: a setting is there only while its feature uses it; a hidden one keeps its value
	const uses = {
		tldWildcard: [['on', 'off'], 'tldExclusions'],	// issue #6742: the list narrows Adblock rules too
		tldAllow: [['on'], 'tldAllowList'],
		top1m: [['on'], 'top1mCount', 'top1mInclusions'],
		idnMode: [['confusable'], 'idnBlockMalicious', 'idnEscalateSuspicious'],
		safeSearchDoh: [['on'], 'safeSearchDohList[]']
	};
	const showUsed = function() {
		for (const [feature, [values, ...settings]] of Object.entries(uses)) {
			for (const name of settings) {
				decides.find(`[name="${name}"]`).closest('.form-group').toggleClass('hidden', !values.includes($('#' + feature).val()));
			}
		}
	};
	features.on('change', showUsed);
	if (!refused) {
		showUsed();
	}
});
//]]>
</script>
<?php include('foot.inc');
