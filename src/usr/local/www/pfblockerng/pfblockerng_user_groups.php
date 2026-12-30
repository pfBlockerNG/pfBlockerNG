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
$kind = $act === 'user' ? 'users' : 'userGroups';
$loaded = is_string($_REQUEST['id'] ?? NULL) ? $_REQUEST['id'] : '';
$posted = NULL;

if ($_POST && isset($_POST['save']) && $act !== '') {
	$posted = array_diff_key($_POST, array('__csrf_magic' => '', 'save' => '', 'act' => ''));
	$input_errors = $act === 'user' ? pfb_policy_user_save($posted) : pfb_policy_user_group_save($posted);
	if (!$input_errors) {
		$name = pfb_sanitize_text($posted['name']);
		$said = $act === 'user' ? pfb_text('policy.saved.user', ['name' => $name]) : pfb_text('policy.saved.user_group', ['name' => $name]);
		header('Location: ' . pfb_policy_done_url(PFB_USER_GROUPS_PAGE, $said));
		exit;
	}
	$loaded = pfb_policy_form_loaded($kind, $posted, $input_errors);
} elseif ($_POST && in_array($_POST['delete'] ?? '', array('users', 'userGroups'), TRUE)) {
	$act = '';
	$refused = pfb_policy_delete($_POST['delete'], $loaded);
	if ($refused === NULL) {
		header('Location: ' . pfb_policy_done_url(PFB_USER_GROUPS_PAGE, $_POST['delete'] === 'users' ? pfb_text('policy.deleted.user') : pfb_text('policy.deleted.user_group')));
		exit;
	}
	$input_errors[] = $refused;
}

$clients = pfb_core_policy_clients_settings();
if (!$input_errors && ($fault = pfb_policy_clients_fault()) !== NULL) {
	$input_errors[] = $fault;
}
$entry = array_column($clients[$kind], NULL, PFB_POLICY_KINDS[$kind][1])[$loaded] ?? NULL;
if ($act !== '' && $posted === NULL && $loaded !== '' && $entry === NULL) {
	$input_errors[] = pfb_policy_not_found($kind);
	$act = '';
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.dns'), pfb_text('tab.user_groups'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', $act !== '' ? PFB_USER_GROUPS_PAGE : '@self');
if ($act !== '') {
	$pgtitle[] = $act === 'user' ? pfb_text('policy.user.edit') : pfb_text('policy.user_group.edit');
	$pglinks[] = '@self';
}
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors(array_map('htmlspecialchars', $input_errors));
}
pfb_policy_display_tabs('user_groups');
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
	<div class="panel-heading"><h2 class="panel-title"><?=pfb_text_html('policy.users.label')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed" id="users">
			<thead><tr>
				<th><?=pfb_text_html('policy.name.label')?></th>
				<th><?=pfb_text_html('policy.identifiers.label')?></th>
				<th><?=pfb_text_html('policy.user_groups.label')?></th>
				<th><?=pfb_text_html('policy.description.label')?></th>
				<th><?=pfb_text_html('common.actions')?></th>
			</tr></thead>
			<tbody>
<?php
	foreach ($clients['users'] as $user) {
?>
				<tr>
					<td><?=htmlspecialchars($user['name'])?></td>
					<td><?=$lines(array_column($user['identifiers'], 'identifier'), pfb_text_html('policy.none'))?></td>
					<td><?=$lines($group_names[$user['name']] ?? array(), pfb_text_html('policy.none'))?></td>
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
	<a class="btn btn-success btn-sm" id="adduser" href="<?=PFB_USER_GROUPS_PAGE?>?act=user"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('policy.user.add')?></a>
</nav>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=pfb_text_html('tab.user_groups')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed" id="usergroups">
			<thead><tr>
				<th><?=pfb_text_html('policy.name.label')?></th>
				<th><?=pfb_text_html('policy.members.label')?></th>
				<th><?=pfb_text_html('tab.group_policies')?></th>
				<th><?=pfb_text_html('policy.description.label')?></th>
				<th><?=pfb_text_html('common.actions')?></th>
			</tr></thead>
			<tbody>
<?php
	foreach ($clients['userGroups'] as $group) {
		$members = array();
		foreach (array_column($group['users'], 'user') as $user) {
			$members[] = pfb_text_html('policy.members.user', ['name' => $user]);
		}
		foreach (array_column($group['networks'], 'network') as $network) {
			$members[] = htmlspecialchars($network);
		}
		foreach (array_column($group['aliases'], 'alias') as $alias) {
			$size = $alias_sizes[$alias] ?? NULL;
			$members[] = pfb_text_html('policy.members.alias', ['name' => $alias]) . ' ' . ($size ? pfb_text_html('policy.members.count', ['count' => $size])
				: '<span class="text-danger">' . (!array_key_exists($alias, $alias_sizes) ? pfb_text_html('policy.members.missing')
					: ($size === NULL ? pfb_text_html('policy.members.unreadable') : pfb_text_html('policy.members.empty'))) . '</span>');
		}
?>
				<tr>
					<td><?=htmlspecialchars($group['name'])?></td>
					<td><?=$members ? implode('<br />', $members) : '<span class="text-danger">' . pfb_text_html('policy.members.empty') . '</span>'?></td>
					<td><?=$lines($policy_names[$group['id']] ?? array(), pfb_text_html('policy.none'))?></td>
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
	<a class="btn btn-success btn-sm" id="addgroup" href="<?=PFB_USER_GROUPS_PAGE?>?act=group"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('policy.user_group.add')?></a>
</nav>
<div class="infoblock">
<?php
	print_info_box('<p>' . pfb_text_html('policy.user_groups.intro') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('policy.user_groups.intro.user') . '</li>'
		. '<li>' . pfb_text_html('policy.user_groups.intro.group') . '</li>'
		. '<li>' . pfb_text_html('policy.user_groups.intro.client') . '</li>'
		. '</ul>', 'info', FALSE);
?>
</div>
<?php
	include('foot.inc');
	exit;
}

// The form: as posted after an error, else the entry as it is stored
$text = static fn(string $field): string => is_string($posted[$field] ?? NULL) ? $posted[$field] : '';
$form = new Form(pfb_text('common.save'));
$form->addGlobal(new Form_Input('act', 'act', 'hidden', $act));
$form->addGlobal(new Form_Input('loaded', 'loaded', 'hidden', $loaded));
$form->addGlobal(new Form_Input('seen', 'seen', 'hidden', $posted !== NULL ? (is_string($posted['seen'] ?? NULL) ? $posted['seen'] : '') : pfb_policy_seen($entry ?? array())));
$section = new Form_Section($act === 'user' ? pfb_text('policy.user.title') : pfb_text('policy.user_group.title'));
$section->addInput(new Form_Input('name', '*' . pfb_text('policy.name.label'), 'text', $posted !== NULL ? $text('name') : $entry['name'] ?? '', array('maxlength' => '128')));
$section->addInput(new Form_Input('description', pfb_text('policy.description.label'), 'text', $posted !== NULL ? $text('description') : $entry['description'] ?? ''));

if ($act === 'user') {
	$section->addInput(new Form_Textarea('identifiers', '*' . pfb_text('policy.identifiers.label'),
		$posted !== NULL ? $text('identifiers') : implode("\n", array_column($entry['identifiers'] ?? array(), 'identifier'))))
		->setAttribute('wrap', 'off')
		->setHelp(pfb_text_html('policy.identifiers.help')
			. '<div class="infoblock"><p>' . pfb_text_html('policy.identifiers.help.mac') . '</p><ul>'
			. '<li>' . pfb_text_html('policy.identifiers.help.mac.router') . '</li>'
			. '<li>' . pfb_text_html('policy.identifiers.help.mac.private') . '</li>'
			. '</ul></div>');
} else {
	$picked = static fn(string $field, string $key): array => $posted !== NULL ? array_filter((array) ($posted[$field] ?? array()), 'is_string') : array_column($entry[$field] ?? array(), $key);
	$options = static function (array $names, array $selected): array {	// what is selected stays an option when it is gone
		$names = array_unique(array_merge($names, $selected));
		return array_combine($names, $names);
	};
	$users = $picked('users', 'user');
	$section->addInput(pfb_name_select('users', pfb_text('policy.users.label'), $users, $options(array_column($clients['users'], 'name'), $users)))
		->setHelp(pfb_text_html('policy.users.help'));
	$section->addInput(new Form_Textarea('networks', pfb_text('policy.networks.label'),
		$posted !== NULL ? $text('networks') : implode("\n", array_column($entry['networks'] ?? array(), 'network'))))
		->setAttribute('wrap', 'off')
		->setHelp(pfb_text_html('policy.networks.help'));
	$aliases = $picked('aliases', 'alias');
	$section->addInput(pfb_name_select('aliases', pfb_text('policy.aliases.label'), $aliases, $options(pfb_policy_alias_names(), $aliases)))
		->setHelp(pfb_text_html('policy.aliases.help', [], ['aliases' => '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.aliases') . '</a>'])
			. '<div class="infoblock">' . pfb_text_html('policy.aliases.help.gone') . '</div>');
	$section->addInput(new Form_Checkbox('confirm_empty', pfb_text('policy.confirm_empty.label'), pfb_text('policy.confirm_empty.option'), isset($posted['confirm_empty']), 'on'))
		->setHelp(pfb_text_html('policy.confirm_empty.help'));
}
$form->add($section);
print($form);
include('foot.inc');
