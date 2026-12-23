<?php
/*
 * pfblockerng_user_groups.php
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

// DNS > User Groups (issue #1621): the Users, and the User Groups that Group Policies apply to.

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

$input_errors = array();
$act = in_array($_REQUEST['act'] ?? '', array('user', 'group'), TRUE) ? $_REQUEST['act'] : '';
$loaded = is_string($_REQUEST['id'] ?? NULL) ? $_REQUEST['id'] : '';
$posted = NULL;

if ($_POST && isset($_POST['save']) && $act !== '') {
	$posted = array_diff_key($_POST, array('__csrf_magic' => '', 'save' => '', 'act' => ''));
	$input_errors = $act === 'user' ? pfb_policy_user_save($posted) : pfb_policy_user_group_save($posted);
	if (!$input_errors) {
		$said = sprintf($act === 'user' ? gettext('The User "%s" was saved.') : gettext('The User Group "%s" was saved.'), pfb_sanitize_text($posted['name']));
		header('Location: ' . pfb_policy_done_url(PFB_USER_GROUPS_PAGE, $said));
		exit;
	}
	$loaded = pfb_policy_form_loaded($act === 'user' ? 'users' : 'userGroups', $posted, $input_errors);
} elseif ($_POST && in_array($_POST['delete'] ?? '', array('users', 'userGroups'), TRUE)) {
	$act = '';
	$refused = pfb_policy_delete($_POST['delete'], $loaded);
	if ($refused === NULL) {
		header('Location: ' . pfb_policy_done_url(PFB_USER_GROUPS_PAGE, $_POST['delete'] === 'users' ? gettext('The User was deleted.') : gettext('The User Group was deleted.')));
		exit;
	}
	$input_errors[] = $refused;
}

$clients = pfb_core_policy_clients_settings();
if (!$input_errors && ($fault = pfb_policy_clients_fault()) !== NULL) {
	$input_errors[] = $fault;
}
$kind = $act === 'user' ? 'users' : 'userGroups';
$entry = array_column($clients[$kind], NULL, PFB_POLICY_KINDS[$kind][1])[$loaded] ?? NULL;
if ($act !== '' && $posted === NULL && $loaded !== '' && $entry === NULL) {
	$input_errors[] = sprintf(gettext('The %s does not exist.'), PFB_POLICY_KINDS[$kind][0]);
	$act = '';
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('DNS'), gettext('User Groups'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', $act !== '' ? PFB_USER_GROUPS_PAGE : '@self');
if ($act !== '') {
	$pgtitle[] = $act === 'user' ? gettext('Edit User') : gettext('Edit User Group');
	$pglinks[] = '@self';
}
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors(array_map('htmlspecialchars', $input_errors));
}
pfb_policy_display_tabs('groups');
if (is_string($_GET['savemsg'] ?? NULL) && !$input_errors) {
	print_info_box(htmlspecialchars($_GET['savemsg']), 'success');
}

if ($act === '') {
	$group_names = array();
	foreach ($clients['userGroups'] as $group) {
		foreach (array_column($group['users'], 'user') as $user) {
			$group_names[$user][] = $group['name'];
		}
	}
	$policy_names = array();
	foreach ($clients['policies'] as $policy) {
		foreach (array_column($policy['userGroups'], 'group') as $id) {
			$policy_names[$id][] = $policy['name'];
		}
	}
	$alias_sizes = pfb_policy_alias_sizes();
	$lines = static fn(array $texts, string $none): string => $texts ? implode('<br />', array_map('htmlspecialchars', $texts)) : $none;
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Users')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed" id="users">
			<thead><tr>
				<th><?=gettext('Name')?></th>
				<th><?=gettext('Addresses')?></th>
				<th><?=gettext('User Groups')?></th>
				<th><?=gettext('Description')?></th>
				<th><?=gettext('Actions')?></th>
			</tr></thead>
			<tbody>
<?php
	foreach ($clients['users'] as $user) {
?>
				<tr>
					<td><?=htmlspecialchars($user['name'])?></td>
					<td><?=$lines(array_column($user['identifiers'], 'identifier'), gettext('None'))?></td>
					<td><?=$lines($group_names[$user['name']] ?? array(), gettext('None'))?></td>
					<td><?=htmlspecialchars($user['description'])?></td>
					<td><?=pfb_policy_row_buttons(PFB_USER_GROUPS_PAGE, 'user', 'users', $user['name'], $user['name'])?></td>
				</tr>
<?php
	}
?>
			</tbody>
		</table>
	</div>
</div>
<nav class="action-buttons">
	<a class="btn btn-success btn-sm" id="adduser" href="<?=PFB_USER_GROUPS_PAGE?>?act=user"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=gettext('Add User')?></a>
</nav>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('User Groups')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed" id="usergroups">
			<thead><tr>
				<th><?=gettext('Name')?></th>
				<th><?=gettext('Members')?></th>
				<th><?=gettext('Group Policies')?></th>
				<th><?=gettext('Description')?></th>
				<th><?=gettext('Actions')?></th>
			</tr></thead>
			<tbody>
<?php
	foreach ($clients['userGroups'] as $group) {
		$members = array();
		foreach (array_column($group['users'], 'user') as $user) {
			$members[] = sprintf(gettext('User %s'), htmlspecialchars($user));
		}
		foreach (array_column($group['networks'], 'network') as $network) {
			$members[] = htmlspecialchars($network);
		}
		foreach (array_column($group['aliases'], 'alias') as $alias) {
			$size = $alias_sizes[$alias] ?? NULL;
			$members[] = sprintf(gettext('Alias %s'), htmlspecialchars($alias)) . ' ' . ($size ? sprintf(gettext('(entries: %d)'), $size)
				: '<span class="text-danger">' . (!array_key_exists($alias, $alias_sizes) ? gettext('(does not exist)')
					: ($size === NULL ? gettext('(members cannot be read)') : gettext('(no members)'))) . '</span>');
		}
?>
				<tr>
					<td><?=htmlspecialchars($group['name'])?></td>
					<td><?=$members ? implode('<br />', $members) : '<span class="text-danger">' . gettext('(no members)') . '</span>'?></td>
					<td><?=$lines($policy_names[$group['id']] ?? array(), gettext('None'))?></td>
					<td><?=htmlspecialchars($group['description'])?></td>
					<td><?=pfb_policy_row_buttons(PFB_USER_GROUPS_PAGE, 'group', 'userGroups', $group['id'], $group['name'])?></td>
				</tr>
<?php
	}
?>
			</tbody>
		</table>
	</div>
</div>
<nav class="action-buttons">
	<a class="btn btn-success btn-sm" id="addgroup" href="<?=PFB_USER_GROUPS_PAGE?>?act=group"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=gettext('Add User Group')?></a>
</nav>
<div class="infoblock">
<?php
	print_info_box('<p>A <strong>Group Policy</strong> applies to the clients of its User Groups.</p>'
		. '<ul>'
		. '<li>A <strong>User</strong> is a person or a device, with all of its addresses. Add one to give several addresses one name.</li>'
		. '<li>A <strong>User Group</strong> holds Users, addresses, networks and firewall aliases. A whole network needs no User.</li>'
		. '<li>A client that fits several Users is the one with the most specific address: a MAC address first, then an IP address, then the smallest network.</li>'
		. '</ul>', 'info', FALSE);
?>
</div>
<?php
	include('foot.inc');
	exit;
}

// The form: as posted after an error, else the entry as it is stored
$text = static fn(string $field): string => is_string($posted[$field] ?? NULL) ? $posted[$field] : '';
$form = new Form('Save');
$form->addGlobal(new Form_Input('act', 'act', 'hidden', $act));
$form->addGlobal(new Form_Input('loaded', 'loaded', 'hidden', $loaded));
$form->addGlobal(new Form_Input('seen', 'seen', 'hidden', $posted !== NULL ? (is_string($posted['seen'] ?? NULL) ? $posted['seen'] : '') : pfb_policy_seen($entry ?? array())));
$section = new Form_Section($act === 'user' ? 'User' : 'User Group');
$section->addInput(new Form_Input('name', '*' . gettext('Name'), 'text', $posted !== NULL ? $text('name') : $entry['name'] ?? '', array('maxlength' => '128')));
$section->addInput(new Form_Input('description', gettext('Description'), 'text', $posted !== NULL ? $text('description') : $entry['description'] ?? ''));

if ($act === 'user') {
	$section->addInput(new Form_Textarea('identifiers', '*' . gettext('Addresses'),
		$posted !== NULL ? $text('identifiers') : implode("\n", array_column($entry['identifiers'] ?? array(), 'identifier'))))
		->setAttribute('wrap', 'off')
		->setHelp('One IP address, network or MAC address per line. Each can belong to one User only.'
			. '<div class="infoblock"><p>A MAC address follows a device when its IP address changes, and covers both IPv4 and IPv6. It does not work for:</p><ul>'
			. '<li>a client behind another router</li>'
			. '<li>a device that changes its MAC address, such as a phone with a private Wi-Fi address: turn that off for this network, or add the device again</li>'
			. '</ul></div>');
} else {
	$picked = static fn(string $field, string $key): array => $posted !== NULL ? array_filter((array) ($posted[$field] ?? array()), 'is_string') : array_column($entry[$field] ?? array(), $key);
	$options = static function (array $names, array $selected): array {	// what is selected stays an option when it is gone
		$names = array_unique(array_merge($names, $selected));
		return array_combine($names, $names);
	};
	$users = $picked('users', 'user');
	$section->addInput(new Form_Select('users', gettext('Users'), $users, $options(array_column($clients['users'], 'name'), $users), TRUE))
		->setHelp('Use CTRL-click or COMMAND-click to select several.');
	$section->addInput(new Form_Textarea('networks', gettext('Addresses and Networks'),
		$posted !== NULL ? $text('networks') : implode("\n", array_column($entry['networks'] ?? array(), 'network'))))
		->setAttribute('wrap', 'off')
		->setHelp('One IP address or network per line, for example <code>192.168.20.0/24</code>.');
	$aliases = $picked('aliases', 'alias');
	$section->addInput(new Form_Select('aliases', gettext('Aliases'), $aliases, $options(pfb_policy_alias_names(), $aliases), TRUE))
		->setHelp('Host and Network <a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">Firewall Aliases</a>. A change of an alias takes effect here without a new save.'
			. '<div class="infoblock">An alias that is deleted or renamed switches off every Group Policy of this User Group, and a notice says so. An alias without members matches no client.</div>');
	$section->addInput(new Form_Checkbox('confirm_empty', gettext('Empty Aliases'), gettext('Store aliases without members'), isset($posted['confirm_empty']), 'on'))
		->setHelp('Confirm a new alias above that has no members now. Stored aliases need no confirmation.');
}
$form->add($section);
print($form);
include('foot.inc');
