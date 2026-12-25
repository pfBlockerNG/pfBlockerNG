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

if ($_POST && isset($_POST['save']) && $act !== '') {
	$posted = array_diff_key($_POST, array('__csrf_magic' => '', 'save' => '', 'act' => ''));
	$input_errors = $act === 'policy' ? pfb_policy_save($posted) : pfb_policy_only_groups_save($posted);
	if (!$input_errors) {
		$done = $act === 'policy' ? sprintf(gettext('The Group Policy "%s" was saved.'), pfb_sanitize_text($posted['name'])) : gettext('Baseline was saved.');
	}
	$loaded = pfb_policy_form_loaded('policies', $posted, $input_errors);
} elseif ($_POST && (isset($_POST['delete']) || isset($_POST['move']))) {
	$act = '';
	$refused = isset($_POST['delete']) ? pfb_policy_delete('policies', $loaded) : pfb_policy_move($loaded, $_POST['move'] === 'up' ? -1 : 1);
	if ($refused === NULL) {
		$done = isset($_POST['delete']) ? gettext('The Group Policy was deleted.') : gettext('The order of the Group Policies was changed.');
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
	$input_errors[] = gettext('The Group Policy does not exist.');
	$act = '';
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('DNS'), gettext('Group Policies'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', $act !== '' ? PFB_GROUP_POLICIES_PAGE : '@self');
if ($act !== '') {
	$pgtitle[] = $act === 'policy' ? gettext('Edit') : gettext('Baseline');
	$pglinks[] = '@self';
}
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors(array_map('htmlspecialchars', $input_errors));
}
pfb_policy_display_tabs('policies');
if (is_string($_GET['savemsg'] ?? NULL) && !$input_errors) {
	print_info_box(htmlspecialchars($_GET['savemsg']), 'success');
}

$group_names = array_column($clients['userGroups'], 'name', 'id');
$dnsbl_groups = pfb_policy_dnsbl_groups();

if ($act === '') {
	$alias_names = pfb_policy_alias_names();
	$last = count($clients['policies']) - 1;
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Group Policies')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed" id="policies">
			<thead><tr>
				<th><?=gettext('Order')?></th>
				<th><?=gettext('State')?></th>
				<th><?=gettext('Name')?></th>
				<th><?=gettext('User Groups')?></th>
				<th><?=gettext('Schedule')?></th>
				<th><?=gettext('Decides by')?></th>
				<th><?=gettext('Actions')?></th>
			</tr></thead>
			<tbody>
<?php
	foreach ($clients['policies'] as $i => $policy) {
		$missing = pfb_policy_missing($policy, $clients, $alias_names, $dnsbl_groups);
		$moves = '';
		foreach (array('up' => array($i > 0, gettext('Move %s up')), 'down' => array($i < $last, gettext('Move %s down'))) as $way => [$possible, $label]) {
			$moves .= "<button type=\"submit\" name=\"move\" value=\"{$way}\" class=\"btn btn-xs btn-default\"" . ($possible ? '' : ' disabled') . ' aria-label="'
				. htmlspecialchars(sprintf($label, $policy['name'])) . "\"><i class=\"fa-solid fa-arrow-{$way}\" aria-hidden=\"true\"></i></button> ";
		}
?>
				<tr>
					<td><?=$i + 1?></td>
					<td><?=$policy['enabled'] ? gettext('Enabled') : gettext('Disabled')?><?=$missing ? '<br /><span class="text-danger">' . gettext('Does not apply:') . ' ' . implode('; ', array_map('htmlspecialchars', $missing)) . '</span>' : ''?></td>
					<td><?=htmlspecialchars($policy['name'])?><?=$policy['description'] === '' ? '' : '<br /><small>' . htmlspecialchars($policy['description']) . '</small>'?></td>
					<td><?=implode('<br />', array_map(static fn(array $g): string => htmlspecialchars($group_names[$g['group']] ?? $g['group']), $policy['userGroups']))?></td>
					<td><?=$policy['schedule'] === '' ? gettext('Always') : htmlspecialchars($policy['schedule'])?></td>
					<td><?=implode('<br />', array_map('htmlspecialchars', pfb_policy_summary($policy)))?></td>
					<td><?=pfb_policy_row_buttons(PFB_GROUP_POLICIES_PAGE, 'policy', 'policies', $policy['id'], $policy['name'], $moves)?></td>
				</tr>
<?php
	}
?>
				<tr id="baseline">
					<td><?=gettext('Last')?></td>
					<td><?=gettext('Enabled')?></td>
					<td><strong><?=gettext('Baseline')?></strong></td>
					<td><?=gettext('All clients')?></td>
					<td><?=gettext('Always')?></td>
					<td><?=gettext('The DNSBL settings')?></td>
					<td><a class="btn btn-xs btn-info" href="<?=PFB_GROUP_POLICIES_PAGE?>?act=baseline" aria-label="<?=gettext('Edit Baseline')?>"><i class="fa-solid fa-pencil icon-embed-btn" aria-hidden="true"></i><?=gettext('Edit')?></a></td>
				</tr>
			</tbody>
		</table>
	</div>
</div>
<nav class="action-buttons">
<?php
	if ($group_names) {
?>
	<a class="btn btn-success btn-sm" id="addpolicy" href="<?=PFB_GROUP_POLICIES_PAGE?>?act=policy"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=gettext('Add')?></a>
<?php
	} else {
?>
	<a class="btn btn-success btn-sm" id="addgroup" href="<?=PFB_USER_GROUPS_PAGE?>?act=group"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=gettext('Add a User Group first')?></a>
<?php
	}
?>
</nav>
<div class="infoblock">
<?php
	print_info_box('<p>A Group Policy decides for the clients of its User Groups before the DNSBL settings do.</p>'
		. '<ul>'
		. '<li>The policies of a client are asked from the top. The first one that permits, blocks or redirects a domain decides.</li>'
		. '<li>Within one policy, a block wins over SafeSearch, and SafeSearch wins over a permit.</li>'
		. '<li><strong>Baseline</strong> is always last and applies to every client. It is what the <strong>DNSBL</strong>, <strong>DNSBL Groups</strong>, <strong>DNSBL Category</strong> and <strong>DNSBL SafeSearch</strong> pages say.</li>'
		. '<li>The first policy of a client that sets a <strong>Zero Trust Mode</strong> decides it. <strong>Bypass all</strong> counts as <strong>Off</strong>. Without one, the <strong>Mode</strong> on the <strong>DNS General</strong> page applies.</li>'
		. '<li><strong>DNSBLIP</strong> and the other firewall rules of pfBlockerNG apply to the whole firewall, whatever a policy says.</li>'
		. '</ul>', 'info', FALSE);
?>
</div>
<?php
	include('foot.inc');
	exit;
}

$form = new Form('Save');
$form->addGlobal(new Form_Input('act', 'act', 'hidden', $act));
// The names selected in a list: as posted after an error, else as stored. What is selected stays an option when it is gone
$picked = static fn(string $field, array $stored, string $key = 'group'): array => $posted !== NULL ? array_filter((array) ($posted[$field] ?? array()), 'is_string') : array_column($stored, $key);
$group_options = static function (array $selected, bool $all = FALSE) use ($dnsbl_groups): array {
	$options = array();
	foreach ($dnsbl_groups + array_fill_keys($selected, FALSE) as $name => $on) {
		if ($on || $all || in_array((string) $name, $selected, TRUE)) {
			$options[$name] = $on ? (string) $name : sprintf(gettext('%s (does not exist or is disabled)'), $name);
		}
	}
	return $options;
};

// which version of the stored settings this form was opened on
$form->addGlobal(new Form_Input('seen', 'seen', 'hidden', $posted !== NULL ? (is_string($posted['seen'] ?? NULL) ? $posted['seen'] : '') : pfb_policy_seen($act === 'baseline' ? $clients['policyOnlyGroups'] : $entry ?? array())));
if ($act === 'baseline') {
	$selected = $picked('policyOnlyGroups', $clients['policyOnlyGroups']);
	$section = new Form_Section('Baseline');
	$section->addInput(new Form_StaticText(gettext('Settings'), 'Baseline blocks by every enabled DNSBL group and by the settings of these pages:'
		. '<ul><li><a href="/pfblockerng/pfblockerng_dnsbl.php">DNSBL</a></li><li><a href="/pfblockerng/pfblockerng_category.php?type=dnsbl">DNSBL Groups</a></li>'
		. '<li><a href="/pfblockerng/pfblockerng_blacklist.php">DNSBL Category</a></li><li><a href="/pfblockerng/pfblockerng_safesearch.php">DNSBL SafeSearch</a></li></ul>'));
	$section->addInput(pfb_name_select('policyOnlyGroups', gettext('DNSBL Groups for Policies Only'), $selected, $group_options($selected, TRUE)))
		->setHelp('Baseline does not block by the selected groups: only the Group Policies that name them do. Use CTRL-click or COMMAND-click to select or clear several.');
	$form->add($section);
	print($form);
	include('foot.inc');
	exit;
}

// The fields: as posted after an error, else as the policy is stored, else a new one's
$features = pfb_policy_features();
$stored = $entry ?? array('enabled' => TRUE, 'idnBlockMalicious' => TRUE, 'top1mCount' => 1000, 'logging' => 'disabled_log') + array_fill_keys(array_keys($features), 'fallthrough');
$value = static fn(string $field): string => $posted === NULL ? (string) ($stored[$field] ?? '') : (is_string($posted[$field] ?? NULL) ? $posted[$field] : '');
$on = static fn(string $field): bool => $posted === NULL ? !empty($stored[$field]) : isset($posted[$field]);
$label = static fn(string $field): string => gettext(PFB_POLICY_LABELS[$field]);
$check = static fn(string $field, string $text): Form_Checkbox => new Form_Checkbox($field, $label($field), $text, $on($field), 'on');
$feature = static fn(string $field): Form_Select => new Form_Select($field, $label($field), $value($field), $features[$field]);
$lines = static function (string $field) use ($posted, $stored, $value, $label): Form_Textarea {
	$key = pfb_core_policy_content_fields()[$field][2][0];
	return (new Form_Textarea($field, $label($field), $posted !== NULL ? $value($field) : implode("\n", array_column($stored[$field] ?? array(), $key))))->setAttribute('wrap', 'off');
};
$form->addGlobal(new Form_Input('loaded', 'loaded', 'hidden', $loaded));

$section = new Form_Section('Group Policy');
$section->addInput($check('enabled', gettext('Enable this Group Policy')));
$section->addInput(new Form_Input('name', '*' . $label('name'), 'text', $value('name'), array('maxlength' => '128')));
$section->addInput(new Form_Input('description', gettext('Description'), 'text', $value('description')));
$selected = $picked('userGroups', $stored['userGroups'] ?? array());
foreach (array_diff($selected, array_keys($group_names)) as $gone) {
	$group_names[$gone] = sprintf(gettext('%s (does not exist)'), $gone);
}
$section->addInput(pfb_name_select('userGroups', '*' . $label('userGroups'), $selected, $group_names))
	->setHelp('The policy applies to every client in one of these <a href="' . PFB_USER_GROUPS_PAGE . '">User Groups</a>. Use CTRL-click or COMMAND-click to select several.');
$schedules = array_keys((array) pfb_core_client_policy_schedules());
$schedule = $value('schedule');
$schedule_options = array('' => gettext('Always')) + array_combine($schedules, $schedules);
if (!isset($schedule_options[$schedule])) {
	$schedule_options[$schedule] = sprintf(gettext('%s (does not exist)'), $schedule);
}
$section->addInput(pfb_name_select('schedule', $label('schedule'), $schedule, $schedule_options))
	->setHelp('When the policy applies, by one of the <a href="/firewall_schedule.php" target="_blank" rel="noopener noreferrer">Firewall Schedules</a>. It starts and ends on time, without an Update.'
		. '<div class="infoblock">A change of the Schedule takes effect here without a new save. If it is deleted or renamed, the policy does not apply, and a notice says so.</div>');
$section->addInput($check('bypassAll', gettext('No later policy and not Baseline blocks or changes an answer for these clients')))
	->setHelp('A policy before this one still decides for these clients. After it, SafeSearch, No AAAA, Zero Trust, every later policy and Baseline do not apply. <strong>DNSBLIP</strong> still applies.');
$form->add($section);

$section = new Form_Section('DNSBL Groups and Rules');
$section->addClass('decides');
$selected = $picked('dnsblGroups', $stored['dnsblGroups'] ?? array());
$section->addInput(pfb_name_select('dnsblGroups', $label('dnsblGroups'), $selected, $group_options($selected)))
	->setHelp('The policy blocks by these groups. A group must be enabled to be added.');
$section->addInput($lines('permit'))->setHelp('One domain per line. A leading dot covers the domain and everything under it: <code>.example.com</code>.');
$section->addInput($lines('deny'))->setHelp('One domain per line, as above.');
$section->addInput(new Form_Checkbox('confirm_suffix', gettext('Whole Suffixes'), gettext('Store rules that cover a whole suffix'), isset($posted['confirm_suffix']), 'on'))
	->setHelp('Confirm a new rule such as <code>.xyz</code> or <code>.co.uk</code> above: it decides for <strong>every</strong> domain of that suffix. Stored rules need no confirmation.');
$section->addInput($lines('permitRegex'))->setHelp('One regular expression per line. Text after <code>#</code> is a description.');
$form->add($section);

$section = new Form_Section('Features');
$section->addClass('decides');
$section->addInput(new Form_StaticText(gettext('Settings'), '<ul><li><strong>Fall through</strong>: this policy says nothing about the feature. The next policy of the client decides, and Baseline is the last.</li>'
	. '<li><strong>On</strong>: the feature works as set here, and the later policies and Baseline still add theirs.</li>'
	. '<li><strong>Off</strong>: the feature is off for these clients, in every later policy and in Baseline too. Wildcard Blocking is the exception: its Off is for the groups of this policy alone.</li></ul>'
	. 'A list below counts only while its feature is <strong>On</strong>.'));
$section->addInput($feature('regex'))->setHelp('Block the names that match a regular expression.');
$section->addInput($lines('denyRegex'))->setHelp('One regular expression per line. Text after <code>#</code> is a description.');
$section->addInput($feature('tldWildcard'))
	->setHelp('Block every subdomain of the domains in the DNSBL groups of this policy. With <strong>Fall through</strong>, they are blocked as Baseline blocks its own. <strong>Off</strong> is for the groups of this policy alone: the later policies and Baseline keep theirs.');
$section->addInput($lines('tldExclusions'))->setHelp('One domain or TLD per line that <strong>' . $label('tldWildcard') . '</strong> leaves alone.');
$section->addInput($feature('tldAllow'))->setHelp('Block every TLD that is not in the list. Names under shared-hosting suffixes such as <code>github.io</code> are allowed as Baseline allows them, by <strong>Allow Shared-Hosting Suffixes (PSL PRIVATE)</strong> on the DNSBL page.');
$section->addInput($lines('tldAllowList'))->setHelp('One TLD per line, for example <code>com</code>.');
$section->addInput($feature('top1m'))->setHelp('Permit the most visited domains: no DNSBL group of this policy, no later policy and not Baseline blocks them. The domains that this policy denies, and those in the Custom List of its groups, stay blocked.');
$section->addInput(new Form_Input('top1mCount', $label('top1mCount'), 'number', $value('top1mCount'), array('min' => '1', 'max' => '1000000')));
$section->addInput($lines('top1mInclusions'))->setHelp('One TLD per line. Only domains of these TLDs are permitted.');
$section->addInput($feature('idnMode'))->setHelp('Block internationalized domain names.');
$section->addInput($check('idnBlockMalicious', gettext('Block names that imitate another')));
$section->addInput($check('idnEscalateSuspicious', gettext('Block suspicious names too')));
$section->addInput($feature('cnameValidation'))->setHelp('Check the CNAME targets of an answer too.');
$section->addInput($feature('noAaaa'))->setHelp('Give no IPv6 address for the domains in the list.');
$section->addInput($lines('noAaaaList'))->setHelp('One domain per line. A leading dot covers everything under it too.');
$section->addInput($feature('safeSearch'))->setHelp('Redirect search sites to their SafeSearch addresses.');
$section->addInput($feature('safeSearchYoutube'));
$section->addInput($feature('safeSearchDoh'))->setHelp('Block the servers in the list.');
$servers = $picked('safeSearchDohList', $stored['safeSearchDohList'] ?? array(), 'host');
$server_options = array_unique(array_merge(pfb_policy_doh_servers(), $servers));
$section->addInput(new Form_Select('safeSearchDohList', $label('safeSearchDohList'), $servers, array_combine($server_options, $server_options), TRUE))
	->setAttribute('size', '20')
	->setHelp('A server also covers the servers whose names end in its name. Use CTRL-click or COMMAND-click to select several.');
$section->addInput(new Form_Select('logging', $label('logging'), $value('logging'), pfb_dnsbl_mechanism_labels()))
	->setHelp('How a block by this policy is answered, and whether it is logged.');
$form->add($section);

// issue #5744
$section = new Form_Section('Zero Trust (pfB-ZTA)');
$section->addClass('decides');
$section->addInput($feature('ztaMode'))
	->setHelp('What happens to new connections of these clients to addresses that <strong>pfB-DNS</strong> did not give them. <strong>Enforce</strong> blocks them, so use <strong>Monitor</strong> first. Default: <strong>Fall through</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li><strong>Fall through</strong>: the next policy of the client decides. The last is the <strong>Mode</strong> on <a href="/pfblockerng/pfblockerng_dns_general.php">DNS General</a>.</li>'
		. '<li><strong>Off</strong>: Zero Trust does not apply to these clients.</li>'
		. '<li><strong>Tag only</strong>, <strong>Monitor</strong> and <strong>Enforce</strong>: as on that page.</li>'
		. '</ul>'
		. '<p>Works only on the <strong>Protected interfaces</strong> of that page, and while <strong>DNSBL</strong> is enabled. To protect only the clients of a policy, select their interfaces there, leave its <strong>Mode</strong> on <strong>Disabled</strong>, and set the mode here.</p>'
		. '<p>A User Group with only IPv4 addresses does not cover the IPv6 connections of its devices. Add their IPv6 network to the group, or a User with the MAC address of the device. A new address of such a device can have the <strong>Mode</strong> of <strong>DNS General</strong> for up to a minute, and a device can take new addresses again and again. To avoid that, set <strong>Enforce</strong> there, and <strong>Off</strong> only in policies whose User Groups do not have the network of the device.</p></div>');
$alias = $value('ztaExempt');
$aliases = pfb_policy_alias_names();
$alias_options = array('' => gettext('None')) + array_combine($aliases, $aliases);
$alias_options[$alias] ??= sprintf(gettext('%s (does not exist)'), $alias);
$section->addInput(pfb_name_select('ztaExempt', $label('ztaExempt'), $alias, $alias_options))
	->setHelp('Connections of these clients to the addresses in this Host or Network alias never count as denied. Default: <strong>None</strong>.'
		. '<div class="infoblock"><ul>'
		. '<li>These are in addition to the <strong>Exempt destinations</strong> on <a href="/pfblockerng/pfblockerng_dns_general.php">DNS General</a> and those of the other policies of the client.</li>'
		. '<li>If you rename the alias, select it here again. While it does not exist, this policy exempts no destination, and a notice says so.</li>'
		. '</ul></div>');
$section->addInput($check('ztaShared', gettext('A lookup by one of these clients opens the addresses for all of them')))
	->setHelp('Only for clients behind another router or DNS server, whose own lookups <strong>pfB-DNS</strong> does not see, as it protects less. Default: off.'
		. '<div class="infoblock"><ul>'
		. '<li><strong>pfB-DNS</strong> then sees one address that asks, such as that of the other DNS server, and the connections come from others. The User Groups of this policy must contain both.</li>'
		. '<li>Each client of this policy can then connect to every address that any of them looked up. The lookups of a client that has a bypass count for that client only. To limit that, use a policy for each such network.</li>'
		. '<li>Every policy of a client that has this option counts, not only the first one.</li>'
		. '<li>If the other router translates the addresses of its clients to one address (NAT), and sends their DNS queries to <strong>pfB-DNS</strong> too, this is not necessary.</li>'
		. '<li>Only lookups made while this policy applies count, and the other DNS server does not ask again for what it has in its cache. If the <strong>Zero Trust Mode</strong> must follow a <strong>Schedule</strong>, set this option in another policy, without one.</li>'
		. '<li>If the other DNS server answers from a cache for longer than the DNS record permits, <strong>pfB-DNS</strong> does not see the lookups, and connections can be denied.</li>'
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
			|| $('#ztaShared').is(':checked') || features.toArray().some((field) => $(field).val() !== 'fallthrough');
	};
	bypass.on('change', function() {
		if (bypass.is(':checked') && filled()) {
			if (!confirm(<?=json_encode(gettext('Bypass All clears everything else this policy decides by. Continue?'))?>)) {
				bypass.prop('checked', false);
				return;
			}
			decides.find('textarea, #ztaExempt').val('');
			$('#ztaShared').prop('checked', false);
			decides.find('select[multiple]').val([]);
			features.val('fallthrough');
		}
		decides.toggle(!bypass.is(':checked'));
	});
	decides.toggle(!bypass.is(':checked') || filled());
});
//]]>
</script>
<?php include('foot.inc');
