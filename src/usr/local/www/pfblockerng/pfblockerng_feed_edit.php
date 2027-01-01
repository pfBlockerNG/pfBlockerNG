<?php
/*
 * pfblockerng_feed_edit.php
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

// The editor of one feed (issue #6119): a list that is downloaded, or a Custom Source, whose content is typed here.

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

$text = static fn(string $key, string $default = ''): string => is_string($_REQUEST[$key] ?? NULL) ? $_REQUEST[$key] : $default;
$gtype = isset(PFB_FEEDS_SECTIONS[$text('type')]) ? $text('type') : 'ipv4';
$list_url = "/pfblockerng/pfblockerng_feeds.php?type={$gtype}";
$input_errors = array();

if ($_POST && isset($_POST['save'])) {
	$input_errors = pfb_feed_save($_POST, $gtype)['errors'];
	if (!$input_errors) {
		header("Location: {$list_url}&saved=1");
		exit;
	}
}

$catalog = pfb_catalog_feeds($gtype);
$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
$id = $text('id');
$stored = array_column(array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'is_array'), NULL, 'id')[$id] ?? NULL;
if ($id !== '' && $stored === NULL) {
	header("Location: {$list_url}&gone=1");
	exit;
}
$feed = $stored === NULL ? array('id' => '', 'cron' => $text('new') === PFB_FEED_TYPED ? 'Weekly' : 'EveryDay') + ($text('new') === PFB_FEED_TYPED ? array('text' => '') : array())
	: pfb_feed_now($stored, $catalog);
$kind = pfb_feed_kind($feed, $catalog);
$variant = $kind === PFB_FEED_CATALOG && isset($_REQUEST['variant']);
if ($variant) {
	$kind = PFB_FEED_VARIANT;
	$feed['name'] = pfb_feed_free_name((string) ($feed['name'] ?? ''), array_column(array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'is_array'), 'name'));
}
$typed = $kind === PFB_FEED_TYPED;
$locked = $kind === PFB_FEED_CATALOG;
$uses = pfb_feed_uses($id, $groups);

$schedule = array();
foreach (array('schedule_weekday', 'schedule_hour', 'schedule_minute') as $key) {
	$schedule[$key] = (string) ($feed[$key] ?? PfbConfig::read("gen/pfb_{$key}"));
}
$shown = $input_errors ? array_filter($_POST, 'is_string') : $feed + $schedule;
$shown += array('name' => '', 'url' => '', 'format' => 'auto', 'state' => 'Enabled', 'srcint' => '', 'cron' => $typed ? 'Weekly' : 'Never', 'script_pre' => '', 'script_post' => '',
	'schedule_override' => '', 'credential' => '', 'basic_user' => '', 'basic_password' => '', 'text' => '', 'contentkind' => $feed['content'] ?? 'domains') + $schedule;
if ($locked) {	// what the form shows and does not post
	$shown = array('script_pre' => $feed['script_pre'] ?? '', 'credential' => $feed['credential'] ?? '')
		+ (str_contains($catalog[$id]['url'], '_API_KEY_') ? array() : array('url' => $feed['url'])) + $shown;
}

$shown_mirrors = $typed ? array() : ($input_errors && !$locked ? pfb_feed_posted_mirrors($_POST) : pfb_feed_mirrors($feed));

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.feeds'), pfb_list_type_name($gtype), $id === '' || $variant ? pfb_text('common.add') : pfb_text('common.edit'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_feeds.php', $list_url, '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}
pfb_feeds_display_tabs($gtype);

$form = new Form(pfb_text('common.save'));
foreach (array('type' => $gtype, 'id' => $id, 'new' => $typed ? PFB_FEED_TYPED : '') + ($variant ? array('variant' => 'on') : array()) as $key => $value) {
	$form->addGlobal(new Form_Input($key, $key, 'hidden', $value));
}

$section = new Form_Section($typed ? pfb_text('feed.section.source') : pfb_text('feed.section.feed'));
$section->addInput(new Form_Input('name', '*' . pfb_text('feed.name.label'), 'text', $shown['name']))->setHelp(pfb_text_html('feed.name.help'));
if ($locked) {
	$section->addInput(new Form_StaticText(pfb_text('feed.kind.label'), pfb_text_html('feed.kind.catalog') . '<br />'
		. '<a class="btn btn-xs btn-info" id="ownversion" href="' . htmlspecialchars(pfb_feed_url($gtype, $id) . '&variant=1') . '"><i class="fa-regular fa-clone icon-embed-btn" aria-hidden="true"></i>'
		. pfb_text_html('feed.variant.button') . '</a>'));
} elseif ($kind === PFB_FEED_VARIANT) {
	$origin = $variant ? $id : (string) $feed['catalog_feed'];
	$section->addInput(new Form_StaticText(pfb_text('feed.kind.label'), pfb_text_html('feed.kind.variant', array('name' => $catalog[$origin]['header'] ?? $origin))));
}

if ($typed) {
	if ($gtype === 'dnsbl') {
		$section->addInput(new Form_Select('contentkind', pfb_text('feed.content.label'), $shown['contentkind'],
			pfb_feed_contents()));
	}
	$section->addInput(new Form_Textarea('text', pfb_text('feed.text.label'), $input_errors ? $shown['text'] : (string) base64_decode($shown['text'])))
		->setHelp(pfb_feed_text_help($gtype) . ($gtype === 'dnsbl' ? '' : '<br />' . pfb_text_html('feed.text.help.reserved')))
		->setAttribute('rows', '20')->setAttribute('wrap', 'off')->setAttribute('spellcheck', 'false');
} else {
	$url_input = new Form_Input('url', '*' . pfb_text('feed.address.label'), 'text', $shown['url']);
	if ($locked && !str_contains($catalog[$id]['url'], '_API_KEY_')) {
		$url_input->setAttribute('readonly', 'readonly');
	}
	$section->addInput($url_input)->setHelp($locked ? pfb_text_html('feed.address.help.catalog') : pfb_text_html('feed.address.help', array('file' => '/var/db/pfblockerng/list.txt')));
	$shown_mirrors = $shown_mirrors ?: ($locked ? array() : array(''));	// pfSense's script copies the last row to add one
	foreach ($shown_mirrors as $i => $mirror) {
		$group = new Form_Group($i === 0 ? pfb_text('feed.mirrors.label') : NULL);
		$mirror_input = new Form_Input("mirror-{$i}", NULL, 'text', $mirror, array('aria-label' => pfb_text('feed.mirrors.aria', array('number' => (string) ($i + 1)))) + ($locked ? array('readonly' => 'readonly') : array()));
		$group->add($mirror_input)->setWidth(5);
		if (!$locked) {
			$group->addClass('repeatable');
			$group->add(pfb_row_delete($i, pfb_text_html('feed.mirrors.delete.aria', array('number' => (string) ($i + 1))), TRUE));
		} elseif ($i === count($shown_mirrors) - 1) {
			$mirror_input->setHelp(pfb_text_html('feed.mirrors.help'));
		}
		$section->add($group);
	}
	if (!$locked) {
		$add = new Form_Button('addrow', pfb_text('feed.mirrors.add'), NULL, 'fa-solid fa-plus');
		$add->removeClass('btn-primary')->addClass('btn-success btn-xs')->setAttribute('type', 'button');
		$group = new Form_Group(NULL);
		$group->add(new Form_StaticText(NULL, $add))->setHelp('<span class="pfb-mirrors-help">' . pfb_text_html('feed.mirrors.help') . '</span>'
			. '<span class="pfb-mirrors-none">' . pfb_text_html('feed.mirrors.credentials') . '</span>');
		$section->add($group);
	}
	if (!$locked) {
		$formats = array('auto' => pfb_text('feed.format.auto'), 'regex' => pfb_text('feed.format.regex'), 'rsync' => pfb_text('feed.format.rsync'));
		$help = array(
			'auto'  => $gtype === 'dnsbl' ? pfb_text_html('feed.format.help.auto.dnsbl', array('label' => $formats['auto'])) : pfb_text_html('feed.format.help.auto.ip', array('label' => $formats['auto'])),
			'regex' => pfb_text_html('feed.format.help.regex', array('label' => $formats['regex'])),
			'rsync' => pfb_text_html('feed.format.help.rsync', array('label' => $formats['rsync'], 'address' => 'rsync://user:password@host/module/path')),
		);
		$offered = array_flip(pfb_shared_feed_formats($gtype));
		$section->addInput(new Form_Select('format', pfb_text('feed.format.label'), $shown['format'], array_intersect_key($formats, $offered)))
			->setHelp(pfb_text_html('feed.format.help') . '<div class="infoblock"><ul><li>' . implode('</li><li>', array_intersect_key($help, $offered)) . '</li></ul></div>');
	}
	$modes = array('Enabled' => pfb_text('feed.state.normal'), 'Hold' => pfb_text('feed.state.hold'));
	$section->addInput(new Form_Select('state', pfb_text('feed.state.label'), $shown['state'], $modes))
		->setHelp(pfb_text_html('feed.state.help') . '<div class="infoblock"><ul><li>' . pfb_text_html('feed.state.help.normal', array('label' => $modes['Enabled']))
			. '</li><li>' . pfb_text_html('feed.state.help.hold', array('label' => $modes['Hold'])) . '</li></ul></div>');
	$tls = pfb_feed_tls_cells($shown);
	$no_tls = $shown['credential'] !== '';
	$tls_box = static function (string $cell, string $label, string $help, string $warning, string $set) use ($section, $tls, $no_tls): void {
		$hidden = static fn(bool $hide): string => $hide ? ' style="display: none"' : '';
		$box = $section->addInput(new Form_Checkbox($cell, $label, pfb_text('common.enable'), in_array($cell, $tls, TRUE), 'on'));
		$box->setHelp('<span class="pfb-tls-help"' . $hidden($no_tls) . '>' . $help . '<br /><i class="fa-solid fa-triangle-exclamation text-warning" aria-hidden="true"></i> <span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . $warning . '</span>'
			. '<span class="pfb-tls-none"' . $hidden(!$no_tls) . '>' . $set . '</span>');
		if ($no_tls) {
			$box->setAttribute('disabled', 'disabled');
		}
	};
	$tls_box('skip_cert', pfb_text('feed.skip_cert.label'), pfb_text_html('feed.skip_cert.help'), pfb_text_html('feed.skip_cert.warning'), pfb_text_html('feed.skip_cert.set'));
	$tls_box('old_tls', pfb_text('feed.old_tls.label'), pfb_text_html('feed.old_tls.help'), pfb_text_html('feed.old_tls.warning'), pfb_text_html('feed.old_tls.set'));
}
$form->add($section);

$sets = array_map('strval', array_keys(pfb_credential_sets()));
$set_link = static fn(string $set): string => '<a href="' . htmlspecialchars(pfb_credential_set_url($set)) . '">' . htmlspecialchars(pfb_catalog_credentials()[$set]['label'] ?? $set) . '</a>';
if ($locked && $shown['credential'] !== '') {
	$section = new Form_Section(pfb_text('feed.credentials.section'));
	$section->addInput(new Form_StaticText(pfb_text('feed.credentials.label'), $set_link($feed['credential'])
		. (in_array($feed['credential'], $sets, TRUE) ? '' : '<br />' . pfb_text_html('common.warning') . ' ' . pfb_text_html('feed.credentials.missing'))));
	$form->add($section);
} elseif (!$typed && !$locked && ($sets !== array() || $shown['credential'] !== '')) {
	[$auth, $bearer, $headers] = pfb_feed_authentication($shown);
	$options = array('' => pfb_text('feed.credentials.none')) + array_combine($sets, $sets);
	$options[$shown['credential']] ??= pfb_text('feed.credentials.elsewhere', array('name' => $shown['credential']));
	$section = new Form_Section(pfb_text('feed.credentials.section'), 'feedcredentials');
	$section->addInput(pfb_name_select('credential', pfb_text('feed.credentials.label'), $shown['credential'], $options))
		->setHelp(pfb_text_html('feed.credentials.help', array('field' => '{token}'), array('link' => '<a href="' . PFB_CREDENTIALS_PAGE . '">' . pfb_text_html('feed.credentials.link') . '</a>')));
	$section->addInput(new Form_Select('auth', pfb_text('feed.auth.label'), $auth,
		array('none' => pfb_text('feed.auth.none'), 'basic' => pfb_text('feed.auth.basic'), 'bearer' => pfb_text('feed.auth.bearer'))))->setHelp(pfb_text_html('feed.auth.help'));
	$section->addInput(new Form_Input('basic_user', pfb_text('feed.auth.user'), 'text', $shown['basic_user'], array('autocomplete' => 'off')));
	$section->addInput(new Form_Input('basic_password', pfb_text('feed.auth.password'), 'text', $shown['basic_password'], array('autocomplete' => 'off')));
	$section->addInput(new Form_Input('bearer', pfb_text('feed.auth.token'), 'text', $bearer, array('autocomplete' => 'off')));
	$section->addInput(new Form_Input('headers', pfb_text('feed.headers.label'), 'text', $headers, array('autocomplete' => 'off')))
		->setHelp(pfb_text_html('feed.headers.help', array('example' => 'X-Api-Key: {token} | X-List: full')));
	$form->add($section);
}

$section = new Form_Section(pfb_text('feed.groups.section'));
$names = array_values(array_filter(array_column(array_filter($groups, 'is_array'), 'aliasname'), 'is_string'));
if ($id === '' || $variant) {
	$options = $variant ? array_column($uses, 'name') : $names;
	$chosen = is_array($_REQUEST['groups'] ?? NULL) ? array_values(array_filter($_REQUEST['groups'], 'is_string')) : ($variant && !$input_errors ? $options : array());
	if ($options === array()) {
		$section->addInput(new Form_StaticText(pfb_text('feed.groups.label'), pfb_text_html('feed.groups.none')));
	} else {
		$section->addInput(pfb_name_select('groups', pfb_text('feed.groups.label'), $chosen, array_combine($options, $options)))
			->setHelp($variant ? pfb_text_html('feed.groups.help.variant') : pfb_text_html('feed.groups.help.new') . ($gtype === 'dnsbl' ? '<div class="infoblock">' . pfb_text_html('feed.groups.help.action') . '</div>' : ''));
	}
} else {
	$links = array();
	foreach ($uses as $rowid => $use) {
		$links[] = '<a href="' . htmlspecialchars(pfb_group_url($gtype, $rowid)) . '">' . htmlspecialchars($use['name']) . '</a>' . ($use['on'] ? '' : ' (' . pfb_text_html('common.off') . ')');
	}
	$section->addInput(new Form_StaticText(pfb_text('feed.groups.label'), implode(', ', $links) ?: pfb_text_html('feed.groups.unused')));
}
$form->add($section);

if (!$typed || $gtype !== 'dnsbl') {
	$section = new Form_Section($typed ? pfb_text('feed.frequency.section.typed') : pfb_text('feed.frequency.section'));
	$section->addInput(new Form_Select('cron', pfb_text('feed.frequency.label'), $shown['cron'], pfb_feed_frequencies($typed)))
		->setHelp($typed ? pfb_text_html('feed.frequency.help.typed') : pfb_text_html('feed.frequency.help'));
	$section->addInput(new Form_Checkbox('schedule_override', pfb_text('feed.schedule.override'), pfb_text('common.enable'), $shown['schedule_override'] === 'on', 'on'))
		->setHelp(pfb_text_html('feed.schedule.help'));
	$weekdays = array('1' => pfb_text('common.weekday.monday'), '2' => pfb_text('common.weekday.tuesday'), '3' => pfb_text('common.weekday.wednesday'), '4' => pfb_text('common.weekday.thursday'), '5' => pfb_text('common.weekday.friday'), '6' => pfb_text('common.weekday.saturday'), '7' => pfb_text('common.weekday.sunday'));
	$group = new Form_Group(pfb_text('feed.schedule.label'));
	$group->add(new Form_Select('schedule_weekday', pfb_text('feed.schedule.weekday'), $shown['schedule_weekday'], $weekdays))->setHelp(pfb_text_html('feed.schedule.weekday'))->setWidth(3);
	$group->add(new Form_Select('schedule_hour', pfb_text('feed.schedule.hour'), $shown['schedule_hour'], range(0, 23)))->setHelp(pfb_text_html('feed.schedule.hour'))->setWidth(2);
	$group->add(new Form_Select('schedule_minute', pfb_text('feed.schedule.minute'), $shown['schedule_minute'], array('0' => '00', '15' => '15', '30' => '30', '45' => '45')))
		->setHelp(pfb_text_html('feed.schedule.minute'))->setWidth(2);
	$section->add($group);
	$form->add($section);
}

$prefix = $gtype === 'dnsbl' ? 'dnsbl' : 'ip';
$scripts = pfb_list_script_options($prefix, pfb_list_scripts_core(), array($feed));
$section = new Form_Section(pfb_text('feed.section.advanced'), 'advanced', COLLAPSIBLE|SEC_CLOSED);
if (!$typed) {
	$interfaces = array('' => pfb_text('feed.interface.default')) + pfb_feed_interfaces();
	$interfaces[$shown['srcint']] ??= pfb_text('feed.interface.gone', array('name' => $shown['srcint']));	// so that a save does not replace it with the default (issue #5979)
	$section->addInput(new Form_Select('srcint', pfb_text('feed.interface.label'), $shown['srcint'], $interfaces))->setHelp(pfb_text_html('feed.interface.help'));
}
$script_help = pfb_category_script_help($prefix);
if ($locked) {
	$section->addInput(new Form_StaticText(pfb_text('feed.script.pre'), htmlspecialchars($shown['script_pre']) ?: pfb_text_html('feed.script.none')));
} else {
	$section->addInput(new Form_Select('script_pre', pfb_text('feed.script.pre'), $shown['script_pre'], array('' => pfb_text('feed.script.none')) + $scripts['pre']))->setHelp($script_help['warning']);
}
$section->addInput(new Form_Select('script_post', pfb_text('feed.script.post'), $shown['script_post'], array('' => pfb_text('feed.script.none')) + $scripts['post']))
	->setHelp('<div class="infoblock"><dl class="dl-horizontal">' . $script_help['guide'] . '</dl></div>');
$form->add($section);
print($form);
print_callout(pfb_text_html('common.changes_applied'));

$editor = pfb_editor_enabled();
?>
<?=$typed ? pfb_editor_asset('cm-regex.min.js', $editor) : ''?>
<script type="text/javascript">
//<![CDATA[
events.push(function() {
	function syncSchedule() {
		const own = $('#schedule_override').is(':checked');
		const cron = $('#cron').val();
		$('#schedule_minute').prop('disabled', !own);
		$('#schedule_hour').prop('disabled', !own || cron === '01hour');
		$('#schedule_weekday').prop('disabled', !own || cron !== 'Weekly');
	}
	$('#schedule_override, #cron').on('change', syncSchedule);
	syncSchedule();

	// the help and the editor of the content that is chosen
	function syncContent() {
		$('[data-content]').each(function() {
			$(this).toggle($(this).data('content') === $('#contentkind').val());
		});
		$('#text').prev('.cm-editor').remove();
		if ($('#contentkind').val() === 'regex') {
			<?=pfb_editor_mount_regex($editor, PfbConfig::read('dnsbl/pfb_regex_cap') === PfbToggle::On)?>
		} else {
			<?=pfb_editor_mount_custom_list($editor, $gtype)?>
		}
	}
	$('#contentkind, [name="groups[]"]').on('change', syncContent); // a group can take fewer lines, so the text is checked again
	syncContent();

	// each kind of authentication has its own fields, and without a set there is none
	function syncCredentials() {
		const set = $('#credential').val() !== '';
		if (!set) {
			$('#auth').val('none');
		}
		hideInput('auth', !set);
		hideInput('headers', !set);
		hideInput('basic_user', $('#auth').val() !== 'basic');
		hideInput('basic_password', $('#auth').val() !== 'basic');
		hideInput('bearer', $('#auth').val() !== 'bearer');
		// a set's secrets need a valid certificate and TLS 1.2 (issue #6582)
		$('#skip_cert, #old_tls').prop('disabled', set);
		if (set) {
			$('#skip_cert, #old_tls').prop('checked', false);
		}
		$('.pfb-tls-help').toggle(!set);
		$('.pfb-tls-none').toggle(set);
	}
	if ($('#credential').length) {
		$('#credential, #auth').on('change', syncCredentials);
		syncCredentials();
	}

	// the mirrors, whose rows pfSense's own script adds and deletes; a feed with a login has none
	const mirrorTexts = <?=json_encode(array(
		'aria' => pfb_text('feed.mirrors.aria', array('number' => '{n}')),
		'delete' => pfb_text('feed.mirrors.delete.aria', array('number' => '{n}'))
	), JSON_HEX_TAG | JSON_HEX_AMP)?>;
	function relabelMirrors() {
		$('.repeatable').each(function(i) {
			$(this).find('input').attr('aria-label', mirrorTexts.aria.replaceAll('{n}', i + 1));
			const remove = mirrorTexts.delete.replaceAll('{n}', i + 1);
			$(this).find('[id^="deleterow"]').attr({title: remove, 'aria-label': remove});
		});
	}
	function syncMirrors() {
		// headers and a login of their own need a credential set too; toggle() takes a number as a duration
		const login = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i.test($('#url').val()) || Boolean($('#credential').val());
		$('#addrow, .pfb-mirrors-help').toggle(!login);
		$('.pfb-mirrors-none').toggle(login);
	}
	$('#addrow').on('click', relabelMirrors);	// after pfSense's add_row
	$(document).on('click', '[id^="deleterow"]', function() {
		setTimeout(relabelMirrors, 0);	// once pfSense's delete_row removed the row
	});
	$('#url, #credential').on('input change', syncMirrors);
	syncMirrors();
});
//]]>
</script>
<?php include('foot.inc'); ?>
