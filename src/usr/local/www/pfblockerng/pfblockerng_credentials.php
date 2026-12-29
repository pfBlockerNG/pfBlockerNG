<?php
/*
 * pfblockerng_credentials.php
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

// Feeds > Credentials (issue #4983): the credential sets that feeds and Starlark hooks (issue #5490) use. A stored secret is never rendered back.

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

$input_errors = array();
$savemsg = '';
$request_id = is_string($_REQUEST['id'] ?? NULL) ? $_REQUEST['id'] : '';
$editing = ($_REQUEST['act'] ?? '') === 'edit';
$loaded = $editing ? $request_id : '';
$posted = NULL;

if ($_POST && isset($_POST['save'])) {
	$post = array_diff_key($_POST, array('__csrf_magic' => '', 'save' => '', 'act' => ''));
	$input_errors = pfb_credential_set_save($post);
	if (!$input_errors) {
		header('Location: ' . PFB_CREDENTIALS_PAGE . '?saved=1');
		exit;
	}
	// No typed value is rendered back: without this, a blank one would keep the old value on the next save and say nothing
	$input_errors[] = gettext('Enter any new value again, and select Clear again: they were not kept.');
	$editing = TRUE;
	$loaded = is_string($_POST['loaded'] ?? NULL) ? $_POST['loaded'] : '';
	$posted = array_filter($post, 'is_string');
} elseif ($_POST && isset($_POST['delete'])) {
	$editing = FALSE;
	$refused = pfb_credential_set_delete($request_id);
	if ($refused === NULL) {
		header('Location: ' . PFB_CREDENTIALS_PAGE . '?deleted=1');
		exit;
	}
	$input_errors[] = $refused;
} elseif ($_POST && isset($_POST['move'])) {
	$editing = FALSE;
	$refused = pfb_feed_credentials_move();
	if ($refused === NULL) {
		header('Location: ' . PFB_CREDENTIALS_PAGE . '?moved=1');
		exit;
	}
	$input_errors[] = $refused;
}

$sets = pfb_credential_sets();
$uses = pfb_credential_set_uses();
$catalog = pfb_catalog_credentials();
if ($editing && $posted === NULL && $loaded !== '' && !isset($sets[$loaded])) {
	if (isset($catalog[$loaded]) || isset($uses[$loaded])) {
		$loaded = '';	// a provider of the catalog, or a set that a feed or hook names, as one synced from another firewall: a new set of that name
	} else {
		$input_errors[] = gettext('The credential set does not exist.');
		$editing = FALSE;
	}
}
// A catalog set's provider: its name, and the page to register on
$provider = static fn(string $id): string => htmlspecialchars($catalog[$id]['label']) . (isset($catalog[$id]['register'])
	? ' <a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($catalog[$id]['register']) . '">' . gettext('Register') . '</a>' : '');

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.feeds'), pfb_text('tab.credentials'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_feeds.php', $editing ? PFB_CREDENTIALS_PAGE : '@self');
if ($editing) {
	$pgtitle[] = gettext('Edit');
	$pglinks[] = '@self';
}
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors(array_map('htmlspecialchars', $input_errors));
}
pfb_feeds_display_tabs('credentials');
if (isset($_GET['saved'])) {
	print_info_box(gettext('Saved. Feeds that waited for a value run at the next Update.'), 'success');
} elseif (isset($_GET['deleted'])) {
	print_info_box(gettext('The credential set was deleted.'), 'success');
} elseif (isset($_GET['moved'])) {
	print_info_box(gettext('The keys were moved to credential sets. A feed whose key differs from the one in its set keeps it in its source.'), 'success');
}

if (!$editing) {
	// Feeds an upgrade left as they were because this firewall sends them by HA sync, or that came with a restored configuration
	$movable = array_map('htmlspecialchars', array_column(pfb_feed_credentials_convert(pfb_feed_credentials_sections())[1], 0));
	if ($movable) {
?>
<form action="<?=PFB_CREDENTIALS_PAGE?>" method="post" id="movekeys">
	<div class="panel panel-default">
		<div class="panel-heading"><h2 class="panel-title"><?=gettext('Keys in Feed Sources')?></h2></div>
		<div class="panel-body" style="padding: 10px;">
			<p><?=gettext('These feeds have their key or login in their source. The credential set of their provider can hold it instead.')?></p>
			<ul><li><?=implode('</li><li>', $movable)?></li></ul>
			<p><strong><?=gettext('With HA sync, first upgrade every firewall and store the same credential sets on the others. Then move the keys on the firewall that sends.')?></strong></p>
			<button type="submit" name="move" value="1" class="btn btn-sm btn-primary"><i class="fa-solid fa-key icon-embed-btn" aria-hidden="true"></i><?=gettext('Move to credential sets')?></button>
		</div>
	</div>
</form>
<?php
	}
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Credential Sets')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed" id="credentialsets">
			<thead><tr>
				<th><?=gettext('Name')?></th>
				<th><?=gettext('Fields')?></th>
				<th><?=gettext('Used by')?></th>
				<th><?=gettext('Actions')?></th>
			</tr></thead>
			<tbody>
<?php
	// the stored sets, then the catalog's others, then those a feed or hook names that this firewall lacks, as HA sync leaves them
	foreach ($sets + array_fill_keys(array_keys($catalog + $uses), NULL) as $id => $values) {
		$id = (string) $id;
		$fields = array();
		foreach (pfb_credential_set_fields($id, $values ?? array()) as $name => $field) {
			$label = $field === NULL ? '' : htmlspecialchars($field['label']) . ' ';
			$fields[] = "{$label}<code>" . htmlspecialchars((string) $name) . '</code> ' . (($values[$name] ?? '') !== '' ? gettext('(stored)')
				: ($values === NULL ? '' : '<span class="text-danger">' . gettext('(no value)') . '</span>'));
		}
?>
				<tr>
					<td>
						<code><?=htmlspecialchars($id)?></code> <?=isset($catalog[$id]) ? $provider($id) : ''?>
					</td>
					<td><?=implode('<br />', $fields)?></td>
					<td><?=implode('<br />', array_map('htmlspecialchars', $uses[$id] ?? array())) ?: gettext('Not used')?></td>
					<td>
<?php
		if ($values === NULL) {
?>
						<a class="btn btn-xs btn-success" href="<?=htmlspecialchars(pfb_credential_set_url($id))?>" aria-label="<?=htmlspecialchars(sprintf(gettext('Add %s'), $id))?>"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=gettext('Add')?></a>
					</td>
				</tr>
<?php
			continue;
		}
?>
						<form action="<?=PFB_CREDENTIALS_PAGE?>" method="post">
							<input type="hidden" name="id" value="<?=htmlspecialchars($id)?>" />
							<a class="btn btn-xs btn-info" href="<?=htmlspecialchars(pfb_credential_set_url($id))?>"><i class="fa-solid fa-pencil icon-embed-btn" aria-hidden="true"></i><?=gettext('Edit')?></a>
							<button type="submit" name="delete" value="1" class="btn btn-xs btn-danger" aria-label="<?=htmlspecialchars(sprintf(gettext('Delete %s'), $id))?>"><i class="fa-solid fa-trash-can icon-embed-btn no-confirm" aria-hidden="true"></i><?=gettext('Delete')?></button>
						</form>
					</td>
				</tr>
<?php
	}
?>
			</tbody>
		</table>
	</div>
</div>
<nav class="action-buttons">
	<a class="btn btn-success btn-sm" href="<?=PFB_CREDENTIALS_PAGE?>?act=edit"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=gettext('Add')?></a>
</nav>
<div class="infoblock">
<?php
	print_info_box('<p>A credential set holds the login, key or token of a feed provider. One set serves every feed of that provider: a feed added from the IPv4, IPv6 or DNSBL tab already selects its set. Select one yourself on a feed of your own, or on a Starlark hook under Update &gt; Hooks.</p>'
		. '<ul>'
		. '<li>Stored keys, tokens and passwords are never shown again.</li>'
		. '<li>A set that a feed or a hook uses cannot be deleted.</li>'
		. '<li>HA sync does not copy credential sets. Add the same set, with the same name, on the other firewall. Without it, that firewall does not download the feeds that use the set and keeps their last list, and does not run the hooks that use it.</li>'
		. '</ul>', 'info', FALSE);
?>
</div>
<?php
	include('foot.inc');
	exit;
}

// The rows: as posted after an error, else the set's fields. A value is never rendered, only whether one is stored, unless the catalog
// says the field is no secret, such as a user name
$stored = $sets[$loaded] ?? array();
$id = $request_id;
$fields = pfb_credential_set_fields($id, $stored);
$names = array();
if ($posted !== NULL) {
	foreach ($posted as $key => $name) {
		if (str_starts_with((string) $key, 'name-')) {
			$names[] = $name;
		}
	}
} else {
	$names = array_map('strval', array_keys($fields));
}
$names = $names ?: array('');

$form = new Form('Save');
$form->addGlobal(new Form_Input('act', 'act', 'hidden', 'edit'));
$form->addGlobal(new Form_Input('loaded', 'loaded', 'hidden', $loaded));
// The fields whose value a blank row keeps: after an error still those of the page that was opened
$form->addGlobal(new Form_Input('stored', 'stored', 'hidden',
	$posted['stored'] ?? implode(' ', array_keys(array_filter($stored, static fn(string $value): bool => $value !== '')))));

$section = new Form_Section('Credential Set', 'credentialset');
if (isset($catalog[$id])) {
	$section->addInput(new Form_StaticText(gettext('Provider'), $provider($id)));
}
$name_input = new Form_Input('id', '*' . gettext('Name'), 'text', $id, array('maxlength' => '64'));
if ($loaded !== '' || (isset($catalog[$id]) && ($_GET['id'] ?? '') === $id)) {	// a provider's set opened by its link; a typed name can change
	$name_input->setAttribute('readonly', 'readonly');
}
$section->addInput($name_input)->setHelp('Letters, digits, <code>_</code> or <code>-</code>. Feeds refer to the set by this name, so it cannot be changed later.');

$last = count($names) - 1;
foreach ($names as $i => $name) {
	$n = $i + 1;
	$has_value = ($stored[$name] ?? '') !== '';
	$field = $fields[$name] ?? NULL;
	$open = ($field['secret'] ?? TRUE) === FALSE;
	$label = $i === 0 ? gettext('Fields') : '';
	if ($field !== NULL) {
		$label = $field['label'];	// Form_Group escapes it
	} elseif (isset($catalog[$id], $stored[$name])) {
		$label = gettext('Not used by the provider\'s feeds');
	}
	$group = new Form_Group($label);
	$group->addClass('repeatable');
	$field_input = new Form_Input("name-{$i}", NULL, 'text', $name, array('aria-label' => sprintf(gettext('Field %d name'), $n)));
	if (isset($stored[$name]) || $field !== NULL) {
		$field_input->setAttribute('readonly', 'readonly');
	}
	$group->add($field_input)->setHelp($i === $last ? gettext('Field name') : NULL)->setWidth(3);
	$group->add(new Form_Input("value-{$i}", NULL, $open ? 'text' : 'password', '', array('autocomplete' => $open ? 'off' : 'new-password',
		'placeholder' => !$has_value ? '' : ($open ? sprintf(gettext('%s is stored: leave blank to keep it'), $stored[$name])
			: gettext('A value is stored: leave blank to keep it')), 'aria-label' => sprintf(gettext('Field %d value'), $n))))
		->setHelp($i === $last ? gettext('Value') : NULL)->setWidth(4);
	$group->add($has_value ? (new Form_Checkbox("clear-{$i}", NULL, gettext('Clear'), FALSE, 'on'))->setAttribute('aria-label', sprintf(gettext('Clear field %d'), $n))
		: new Form_StaticText(NULL, ''))->setWidth(1);
	$group->add(new Form_Button("deleterow{$i}", gettext('Delete'), NULL, 'fa-solid fa-trash-can'))
		->removeClass('btn-primary')->addClass('btn-warning btn-xs no-confirm')->setAttribute('type', 'button')	// Enter in a field saves, never deletes a row
		->setAttribute('aria-label', sprintf(gettext('Delete field %d'), $n));
	$section->add($group);
}
$add = new Form_Button('addrow', gettext('Add field'), NULL, 'fa-solid fa-plus');
$add->removeClass('btn-primary')->addClass('btn-success btn-xs')->setAttribute('type', 'button');
$group = new Form_Group(NULL);
$group->add(new Form_StaticText(NULL, $add))->setHelp('One field for each part of the login, for example <code>user</code> and <code>token</code>. Leave a stored value blank to keep it.'
	. '<div class="infoblock"><p>On a feed that uses this set:</p><ul>'
	. '<li>Write <code>{token}</code> in <strong>Source</strong>, after the host, or in <strong>Headers</strong> where the value of <code>token</code> goes.</li>'
	. '<li>Select <strong>Basic auth</strong> or <strong>Bearer token</strong>, then enter the names of the fields that hold the login or the token.</li>'
	. '</ul><p>A feed whose field has no value is not downloaded and keeps its last list.</p></div>');
$section->add($group);
$form->add($section);
print($form);
?>
<script type="text/javascript">
//<![CDATA[
events.push(function() {
	function relabel() {
		$('#credentialset .repeatable').each(function(i) {
			$(this).find('[id^="name-"]').attr('aria-label', 'Field ' + (i + 1) + ' name');
			$(this).find('[id^="value-"]').attr('aria-label', 'Field ' + (i + 1) + ' value');
			$(this).find('[id^="clear-"]').attr('aria-label', 'Clear field ' + (i + 1));
			$(this).find('[id^="deleterow"]').attr('aria-label', 'Delete field ' + (i + 1));
			// pfSense gives the first row's label to the row that takes its place, and to an added one
			$(this).children('label').text($(this).data('label') || (i === 0 ? <?=json_encode(gettext('Fields'))?> : ''));
		});
	}
	$('#credentialset .repeatable').each(function() {
		$(this).data('label', $(this).children('label').text().trim());
	});
	$('#addrow').on('click', function() {	// after pfSense's add_row, which cloned the last row with its stored state
		const added = $('#credentialset .repeatable').last();
		added.find('[id^="name-"]').prop('readonly', false);
		added.find('[id^="value-"]').attr({placeholder: '', type: 'password'});
		added.find('[id^="clear-"]').closest('label').remove();
		relabel();
	});
	$(document).on('click', '[id^="deleterow"]', function() {
		setTimeout(relabel, 0);	// once pfSense's delete_row removed the row
	});
});
//]]>
</script>
<?php include('foot.inc'); ?>
