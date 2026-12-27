<?php
/*
 * pfblockerng_blacklist.php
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

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

// The providers of categories are the files *_global_usage of the package directory (pfb_category_providers()). Which categories are used is
// up to the DNSBL groups, whose entries they are (issue #6102).
$input_errors = array();
if ($_POST && isset($_POST['save'])) {
	$input_errors = array_map('htmlspecialchars', pfb_category_settings_save($_POST));
	if (!$input_errors) {
		header('Location: /pfblockerng/pfblockerng_blacklist.php?saved=1');
		exit;
	}
}

$stored = PfbConfig::readSection('installedpackages/pfblockerngblacklist');
$choices = pfb_category_choices();
if (!$input_errors) {
	$stored['blacklist_freq'] = pfb_dnsbl_blacklist_frequency($stored);
}
$pconfig = array();
foreach ($choices as $key => $options) {
	$value = $input_errors ? $_POST[$key] ?? '' : $stored[$key] ?? '';
	$pconfig[$key] = is_string($value) && isset($options[$value]) ? $value : (string) array_key_first($options);
}
$selected = $input_errors ? array_filter((array) ($_POST['blacklist_selected'] ?? array()), 'is_string') : pfb_csv_list($stored['blacklist_selected'] ?? NULL);
$providers = pfb_category_providers($pconfig['blacklist_lang']);
$logins = array_column(array_filter(is_array($stored['item'] ?? NULL) ? $stored['item'] : array(), 'is_array'), NULL, 'xml');

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('DNS'), gettext('DNSBL Category'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

// Define default Alerts Tab href link (Top row)
$get_req = pfb_alerts_default_page();

$tab_array	= array();
$tab_array[]	= array(gettext('General'),		FALSE,	'/pfblockerng/pfblockerng_general.php');
$tab_array[]	= array(gettext('IP'),			FALSE,	'/pfblockerng/pfblockerng_ip.php');
$tab_array[]	= array(gettext('DNS'),		TRUE,	'/pfblockerng/pfblockerng_dns_general.php');
$tab_array[]	= array(gettext('Update'),		FALSE,	'/pfblockerng/pfblockerng_update.php');
$tab_array[]	= array(gettext('Reports'),		FALSE,	"/pfblockerng/pfblockerng_alerts.php{$get_req}");
$tab_array[]	= array(gettext('Feeds'),		FALSE,	'/pfblockerng/pfblockerng_feeds.php');
$tab_array[]	= array(gettext('Logs'),		FALSE,	'/pfblockerng/pfblockerng_log.php');
$tab_array[]	= array(gettext('Diagnostics'),		FALSE,	'/pfblockerng/pfblockerng_diagnostics.php');
$tab_array[]	= array(gettext('Sync'),		FALSE,	'/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);

$tab_array	= array();
$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
$tab_array[]	= array(gettext('Status'),	FALSE,	'/pfblockerng/pfblockerng_dns_status.php');
$tab_array[]	= array(gettext('DNSBL'),	FALSE,		'/pfblockerng/pfblockerng_dnsbl.php');
$tab_array[]	= array(gettext('DNSBL Groups'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=dnsbl');
$tab_array[]	= array(gettext('DNSBL Category'),	TRUE,	'/pfblockerng/pfblockerng_blacklist.php');
$tab_array[]	= array(gettext('DNSBL SafeSearch'),	FALSE,	'/pfblockerng/pfblockerng_safesearch.php');
$tab_array[]	= array(gettext('User Groups'),	FALSE,	'/pfblockerng/pfblockerng_user_groups.php');
$tab_array[]	= array(gettext('Group Policies'),	FALSE,	'/pfblockerng/pfblockerng_group_policies.php');
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

if (isset($_GET['saved'])) {
	print_info_box(pfb_text_html('category.saved'), 'success');
}

$form = new Form('Save');

$section = new Form_Section('DNSBL Category Settings');
$section->addInput(new Form_StaticText(
	'Links',
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">Firewall Aliases</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">Firewall Rules</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">Firewall Logs</a></small>'
));

$section->addInput(new Form_Select(
	'blacklist_enable',
	gettext('DNSBL Category'),
	$pconfig['blacklist_enable'],
	$choices['blacklist_enable']
))->setHelp('<p>' . pfb_text_html('category.enable.help') . '</p>'
		. '<p>To also block subdomains of listed domains, enable <strong>Wildcard Blocking</strong> on <strong>DNS</strong> &gt; <strong>DNSBL</strong>.</p>')
  ->setAttribute('style', 'width: auto');

if ($providers) {
	$section->addInput(new Form_Select(
		'blacklist_selected',
		gettext('Category Providers'),
		$selected,
		array_column(array_map(static fn(string $id): array => array($id, $providers[$id]['name']), array_keys($providers)), 1, 0),
		TRUE
	))->setHelp('Select the category providers to use.')
	  ->setAttribute('size', count($providers))
	  ->setAttribute('style', 'width: auto');
} else {
	$section->addInput(new Form_StaticText(
		NULL,
		'<span class="text-danger">No category providers are installed.</span>'
	));
}

$section->addInput(new Form_Select(
	'blacklist_lang',
	gettext('Language'),
	$pconfig['blacklist_lang'],
	$choices['blacklist_lang']
))->setHelp(pfb_text_html('category.language.help'))
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'blacklist_freq',
	gettext('Update Frequency'),
	$pconfig['blacklist_freq'],
	$choices['blacklist_freq']
))->setHelp('Default: <strong>Once a day</strong><br />
	Select how often to check for new category databases, which are downloaded only when they changed. Uses <strong>Default Schedule</strong> on <strong>General</strong>.')
  ->setAttribute('style', 'width: auto');

$form->add($section);

$uses = array();
foreach ($providers as $id => $provider) {
	$uses[$id] = pfb_category_provider_uses($id);
	$section = new Form_Section($provider['title'], $id);
	$link = static fn(string $url, string $text): string => '<a href="' . htmlspecialchars($url) . '" target="_blank" rel="noopener noreferrer"><i class="fa-solid fa-globe" aria-hidden="true"></i>&nbsp;' . $text . '</a>';
	$section->addInput(new Form_StaticText(gettext('Links'), $link($provider['website'], pfb_text_html('category.link.website')) . '&emsp;'
		. $link($provider['license'], $provider['login'] ? pfb_text_html('category.link.subscription') : pfb_text_html('category.link.licence'))));
	$links = array();
	foreach ($uses[$id] as $rowid => $name) {
		$links[] = '<a href="' . htmlspecialchars(pfb_group_url('dnsbl', $rowid)) . '">' . htmlspecialchars($name) . '</a>';
	}
	$section->addInput(new Form_StaticText(pfb_text('feed.groups.label'), implode(', ', $links) ?: pfb_text_html('category.groups.none')));
	if ($provider['login']) {
		$section->addInput(new Form_Input("blacklist_{$id}_username", gettext('Username'), 'text', $input_errors ? $_POST["blacklist_{$id}_username"] ?? '' : $logins[$id]['username'] ?? '', array('autocomplete' => 'off')));
		$section->addPassword(new Form_Input("blacklist_{$id}_password", gettext('Password'), 'password', $logins[$id]['password'] ?? '', array('autocomplete' => 'off')));
	}
	$form->add($section);
}

print($form);
print_callout(pfb_text_html('common.changes_applied'));
?>

<script type="text/javascript">
//<![CDATA[
events.push(function() {
	// the groups whose categories stop blocking when their provider is turned off
	const uses = <?=json_encode(array_map('array_values', array_intersect_key($uses, array_flip(pfb_category_providers_on($stored)))), JSON_HEX_TAG | JSON_HEX_AMP | JSON_FORCE_OBJECT)?>;
	const question = <?=json_encode(pfb_text('category.confirm_off'), JSON_HEX_TAG | JSON_HEX_AMP)?>;
	$('#save').click(function(event) {
		const on = $('#blacklist_enable').val() === 'Disable' ? [] : $('[name="blacklist_selected[]"]').val() || [];
		const names = new Set(Object.keys(uses).filter(id => !on.includes(id)).flatMap(id => Object.values(uses[id])));
		if (names.size && !confirm(`${question}\n${[...names].join(', ')}`)) {
			event.preventDefault();
		}
	});
});
//]]>
</script>

<?php include('foot.inc');?>
