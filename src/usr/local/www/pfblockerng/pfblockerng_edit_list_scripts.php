<?php
/*
 * pfblockerng_edit_list_scripts.php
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

// issue #4365: authors the list pre- and post-scripts the IP and DNSBL list editors pick from. It mirrors Edit Hooks
// (pfblockerng_edit_hooks.php) and its gate: deliberately absent from src/etc/inc/priv/pfblockerng.priv.inc, so only a
// full administrator reaches it, and the controller below re-checks isAllowedPage('diag_command.php') before it reads
// any request data. Issue #4454: the scripts are Core's, read and written through its API. Pinned by EditListScriptsPageTest.

require_once('guiconfig.inc');
require_once('globals.inc');
$pfb_els_pkg = '/usr/local/pkg/pfblockerng/pfblockerng.inc';
if (!file_exists($pfb_els_pkg)) {
	$pfb_els_pkg = dirname(__DIR__, 2) . '/pkg/pfblockerng/pfblockerng.inc';
}
require_once($pfb_els_pkg);
$pfb_els_edit = '/usr/local/pkg/pfblockerng/pfblockerng_list_script_edit.inc';
if (!file_exists($pfb_els_edit)) {
	$pfb_els_edit = dirname(__DIR__, 2) . '/pkg/pfblockerng/pfblockerng_list_script_edit.inc';
}
require_once($pfb_els_edit);

global $pfb;
pfb_global();
$pfb_syntaxhl_on = pfb_editor_enabled();

$pfb_els_state = pfb_edit_list_scripts_controller(
	isAllowedPage('diag_command.php'),
	static fn (): array => $_POST,
	static fn (): array => $_GET
);
if ($pfb_els_state['redirect'] !== NULL) {
	header('Location: ' . $pfb_els_state['redirect']);
	exit;
}
$pfb_els_groups = pfb_list_script_groups();
$pfb_els_shipped = pfb_list_script_shipped($pfb_els_state['sel_script'], $pfb_els_state['scripts']);	// issue #6132: open to read only
$pfb_els_lang = pfb_hook_editor_lang_for($pfb_els_state['sel_script'], $pfb_els_state['new_lang']);

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.update'), pfb_text('tab.edit_list_scripts'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_update.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($pfb_els_state['errors']) {
	print_input_errors($pfb_els_state['errors']);
}
if ($pfb_els_state['notice'] !== NULL) {
	print_info_box($pfb_els_state['notice'], 'success');
}
pfb_display_top_tabs('update');
$tab_array_sub = pfb_edit_hooks_tabs('lists');
display_top_tabs($tab_array_sub, TRUE);
pfb_print_pending_changes_box();

print_callout(
	pfb_text_html('hooks.lists.warning'),
	'danger',
	pfb_text_html('hooks.warning.title')
);

$form = new Form(FALSE);

$section = new Form_Section(pfb_text('hooks.lists.section.load'));
$section->addInput(new Form_StaticText(
	pfb_text('hooks.about.label'),
	'<small>' . pfb_text_html('hooks.lists.load') . '</small>'
));
foreach ($pfb_els_groups as $pfb_els_group => $pfb_els_group_label) {
	$pfb_els_rows = '';
	foreach (pfb_list_scripts($pfb_els_group, $pfb_els_state['scripts'])
	    + pfb_list_scripts($pfb_els_group, $pfb_els_state['scripts'], TRUE) as $pfb_els_name) {
		$pfb_els_row_shipped = $pfb_els_state['scripts'][$pfb_els_name];
		$pfb_els_href = '/pfblockerng/pfblockerng_edit_list_scripts.php?' .
			http_build_query(array('group' => $pfb_els_group, 'script' => $pfb_els_name));
		$pfb_els_active = ($pfb_els_state['sel_group'] === $pfb_els_group && $pfb_els_state['sel_script'] === $pfb_els_name);
		$pfb_els_lang_label = match (pfb_hook_editor_lang_for($pfb_els_name, 'sh')) {
			'star' => pfb_text('hooks.language.star'), 'py' => 'Python', default => pfb_text('hooks.language.shell'),
		};
		$pfb_els_safe = htmlspecialchars($pfb_els_name, ENT_QUOTES);
		$pfb_els_rows .= '<tr data-pfb-list-script="' . $pfb_els_safe . '">'
			. '<td' . ($pfb_els_active ? ' class="text-bold"' : '') . '>' . $pfb_els_safe
			. ($pfb_els_row_shipped ? ' <small class="text-muted">' . pfb_text_html('hooks.lists.shipped') . '</small>' : '') . '</td>'
			. '<td>' . htmlspecialchars($pfb_els_lang_label) . '</td>'
			. '<td><a href="' . htmlspecialchars($pfb_els_href) . '" title="'
			. ($pfb_els_row_shipped ? pfb_text_html('hooks.lists.view.title') : pfb_text_html('hooks.editor.load')) . '">'
			. '<i class="fa-solid ' . ($pfb_els_row_shipped ? 'fa-eye" alt="view' : 'fa-pencil" alt="edit') . '"></i></a>'
			. ($pfb_els_row_shipped ? '' : '&emsp;<button type="button" class="btn btn-link btn-xs no-confirm" title="' . pfb_text_html('hooks.lists.delete.title') . '"'
			. ' aria-label="' . pfb_text_html('hooks.lists.delete.title') . '"'
			. ' onclick="pfb_els_delete_script(\'' . $pfb_els_group . '\', \''
			. htmlspecialchars(addslashes($pfb_els_name), ENT_QUOTES) . '\');"><i class="fa-solid fa-trash-can no-confirm"></i></button>') . '</td></tr>';
	}
	if ($pfb_els_rows === '') {
		$pfb_els_rows = '<tr><td colspan="3"><em>' . pfb_text_html('hooks.editor.none') . '</em></td></tr>';
	}
	$section->addInput(new Form_StaticText($pfb_els_group_label,
		'<table class="table table-striped table-hover table-condensed" data-pfb-list-script-table="' . $pfb_els_group . '">'
		. '<thead><tr><th>' . pfb_text_html('hooks.script.label') . '</th><th>' . pfb_text_html('hooks.language.label') . '</th><th>' . pfb_text_html('common.actions')
		. '</th></tr></thead><tbody>' . $pfb_els_rows . '</tbody></table>'));
}
$form->add($section);

$form->addGlobal(new Form_Input('pfb_els_del_group', 'pfb_els_del_group', 'hidden', ''));
$form->addGlobal(new Form_Input('pfb_els_del_script', 'pfb_els_del_script', 'hidden', ''));
$form->addGlobal(new Form_Input('pfb_els_delete', 'pfb_els_delete', 'hidden', ''));

$section = new Form_Section(pfb_text('hooks.lists.section.create'));
$section->addInput(new Form_StaticText(
	pfb_text('hooks.about.label'),
	'<small>' . pfb_text_html('hooks.lists.create') . '</small>'
));
$group = new Form_Group(pfb_text('hooks.lists.new'));
$group->add(new Form_Select('pfb_els_new_group', NULL,
	$pfb_els_state['new_group'] ?: ($pfb_els_state['sel_group'] ?: 'ip_pre'), $pfb_els_groups))->setHelp(pfb_text_html('hooks.lists.group.label'))->setWidth(2);
// RAW values throughout: the Form_* classes escape at render
$group->add(new Form_Input('pfb_els_new_core', NULL, 'text', $pfb_els_state['new_core'], array('placeholder' => 'name_core')))
	->setHelp(pfb_text_html('hooks.editor.name'))->setWidth(4);
$group->add(new Form_Select('pfb_els_new_lang', NULL, $pfb_els_state['new_lang'], pfb_edit_hooks_languages()))
	->setHelp(pfb_text_html('hooks.language.label'))->setWidth(2);
$section->add($group);
$pfb_els_btn = new Form_Button('pfb_els_create', pfb_text('hooks.editor.create'), NULL, 'fa-solid fa-plus');
$pfb_els_btn->removeClass('btn-primary')->addClass('btn-success btn-xs');
$group = new Form_Group(NULL);
$group->add(new Form_StaticText(NULL, $pfb_els_btn));
$section->add($group);
$form->add($section);

$section = new Form_Section(pfb_text('hooks.editor.section'));
$pfb_els_group_label = $pfb_els_groups[$pfb_els_state['sel_group']] ?? '';
$section->addInput(new Form_StaticText($pfb_els_shipped ? pfb_text('hooks.lists.viewing.label') : pfb_text('hooks.editor.editing.label'), ($pfb_els_state['sel_script'] !== '')
	? ($pfb_els_shipped ? pfb_text_html('hooks.lists.viewing', array('script' => $pfb_els_state['sel_script'], 'group' => $pfb_els_group_label))
		: pfb_text_html('hooks.editor.editing', array('script' => $pfb_els_state['sel_script'], 'group' => $pfb_els_group_label)))
	: pfb_text_html('hooks.editor.editing.none')));
$form->addGlobal(new Form_Input('pfb_els_cur_group', 'pfb_els_cur_group', 'hidden', $pfb_els_state['sel_group']));
$form->addGlobal(new Form_Input('pfb_els_cur_script', 'pfb_els_cur_script', 'hidden', $pfb_els_state['sel_script']));
$pfb_els_textarea = new Form_Textarea('pfb_els_content', NULL, $pfb_els_state['content']);
// the hook editor's id: pfb_hooks_editor_render() mounts CodeMirror on it
$pfb_els_textarea->setAttribute('id', 'pfb_hook_editor_content');
$pfb_els_textarea->removeClass('form-control')
	->addClass('row-fluid col-sm-12')
	->setAttribute('rows', '20')
	->setAttribute('wrap', 'off')
	->setAttribute('spellcheck', 'false')
	->setAttribute('style', 'width: 100%; font-family: monospace;');
$section->addInput($pfb_els_textarea);
if ($pfb_els_shipped) {
	$pfb_els_textarea->setAttribute('readonly', 'readonly');
} else {
	$pfb_els_textarea->setHelp(pfb_text_html('hooks.lists.content.help'));
	$pfb_els_btn = new Form_Button('pfb_els_save', pfb_text('common.save'), NULL, 'fa-solid fa-floppy-disk');
	$pfb_els_btn->removeClass('btn-primary')->addClass('btn-primary btn-xs');
	$group = new Form_Group(NULL);
	$group->add(new Form_StaticText(NULL, $pfb_els_btn));
	$section->add($group);
}
$form->add($section);

print($form);
$pfb_els_editor = pfb_hooks_editor_render($pfb_syntaxhl_on && !$pfb_els_shipped, $pfb_els_lang);	// the highlighting editor has no read-only mode
?>
<?=$pfb_els_editor['asset']?>
<script type="text/javascript">
//<![CDATA[
function pfb_els_delete_script(group, script) {
	if (!confirm(<?=json_encode(pfb_text('hooks.lists.delete.confirm', array('script' => '{script}')), JSON_HEX_TAG | JSON_HEX_AMP)?>.replaceAll('{script}', () => script))) {
		return;
	}
	$('#pfb_els_del_group').val(group);
	$('#pfb_els_del_script').val(script);
	$('#pfb_els_delete').val('1');
	$('#pfb_els_del_group').closest('form').submit();
}

events.push(function() {
<?=$pfb_els_editor['mount']?>
});
//]]>
</script>
<?php
include('foot.inc');
?>
