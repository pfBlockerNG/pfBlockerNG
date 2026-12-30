<?php
/*
 * pfblockerng_geoip_page.inc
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

/*
 * One GeoIP continent page. The pages pfblockerng_<continent>.php that pfb_geoip_render_catalog() writes set the variables below and load this file.
 *
 * @var string $continent the name of the continent, in the language of the country data
 * @var string $continent_en the name in the page's address
 * @var array<string, string> $options_countries4
 * @var array<string, string> $options_countries6
 * @var string $options_countries4_cnt
 * @var string $options_countries6_cnt
 */

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb, $continent, $continent_en, $options_countries4, $options_countries6, $options_countries4_cnt, $options_countries6_cnt;
pfb_global();

$options_action = [
	'Disabled' => pfb_text('common.disabled'),
	'Deny_Inbound' => pfb_text('rules.action.deny_inbound'),
	'Deny_Outbound' => pfb_text('rules.action.deny_outbound'),
	'Deny_Both' => pfb_text('rules.action.deny_both'),
	'Permit_Inbound' => pfb_text('rules.action.permit_inbound'),
	'Permit_Outbound' => pfb_text('rules.action.permit_outbound'),
	'Permit_Both' => pfb_text('rules.action.permit_both'),
	'Match_Inbound' => pfb_text('rules.action.match_inbound'),
	'Match_Outbound' => pfb_text('rules.action.match_outbound'),
	'Match_Both' => pfb_text('rules.action.match_both'),
	'Alias_Deny' => pfb_text('rules.action.alias_deny'),
	'Alias_Permit' => pfb_text('rules.action.alias_permit'),
	'Alias_Match' => pfb_text('rules.action.alias_match'),
	'Alias_Native' => pfb_text('rules.action.alias_native'),
];

$options_aliaslog = ['enabled' => pfb_text('common.enabled'), 'disabled' => pfb_text('common.disabled')];

// Collect all pfSense 'Port' Aliases (+ address-bearing types for Custom Source/Destination)
$pfb_ac_lists			= pfb_alias_autocomplete_lists(config_get_path('aliases/alias', []));
$ports_list			= implode(',', array_keys($pfb_ac_lists['ports']));
$networks_list			= implode(',', array_keys($pfb_ac_lists['networks']));

$options_autoproto_in		= $options_autoproto_out	= get_ipprotocols();

$continent_display		= str_replace('_', ' ', "{$continent}");				// Continent name displayed on page
$conf_type			= 'pfblockerng' . strtolower(str_replace('_', '', $continent_en));	// XML config location

$pfb['geoipconfig'] = config_get_path("installedpackages/{$conf_type}/config/0", []);
$options_agateway_in		= $options_agateway_out		= pfb_get_gateways($pfb['geoipconfig']['agateway_in'] ?? '', $pfb['geoipconfig']['agateway_out'] ?? '');

$pconfig = $input_errors = array();
$pconfig['countries4']		= explode(',', $pfb['geoipconfig']['countries4'] ?? '');
$pconfig['countries6']		= explode(',', $pfb['geoipconfig']['countries6'] ?? '');
$pconfig['action'] = pfb_group_action_valid($pfb['geoipconfig']['action'] ?? NULL, 'geoip') ? $pfb['geoipconfig']['action'] : 'Disabled';
$pconfig['aliaslog']		= $pfb['geoipconfig']['aliaslog']			?: 'enabled';

$pconfig['autoaddrnot_in']	= $pfb['geoipconfig']['autoaddrnot_in'];
$pconfig['autoports_in']	= $pfb['geoipconfig']['autoports_in'];
$pconfig['aliasports_in']	= $pfb['geoipconfig']['aliasports_in'];
$pconfig['autoaddr_in']		= $pfb['geoipconfig']['autoaddr_in'];
$pconfig['autonot_in']		= $pfb['geoipconfig']['autonot_in'];
$pconfig['aliasaddr_in']	= $pfb['geoipconfig']['aliasaddr_in'];
$pconfig['autoproto_in']	= $pfb['geoipconfig']['autoproto_in'];
$pconfig['agateway_in']		= $pfb['geoipconfig']['agateway_in'];

$pconfig['autoaddrnot_out']	= $pfb['geoipconfig']['autoaddrnot_out'];
$pconfig['autoports_out']	= $pfb['geoipconfig']['autoports_out'];
$pconfig['aliasports_out']	= $pfb['geoipconfig']['aliasports_out'];
$pconfig['autoaddr_out']	= $pfb['geoipconfig']['autoaddr_out'];
$pconfig['autonot_out']		= $pfb['geoipconfig']['autonot_out'];
$pconfig['aliasaddr_out']	= $pfb['geoipconfig']['aliasaddr_out'];
$pconfig['autoproto_out']	= $pfb['geoipconfig']['autoproto_out'];
$pconfig['agateway_out']	= $pfb['geoipconfig']['agateway_out'];

// Validate input fields and save
if ($_POST) {
	if (isset($_POST['save'])) {

		// Validate Select field options
		$select_options = array(	'action'		=> 'Disabled',
						'aliaslog'		=> 'enabled',
						'aliasports_in'		=> '',
						'aliasports_out'	=> '',
						'aliasaddr_in'		=> '',
						'aliasaddr_out'		=> '',
						'autoproto_in'		=> 'any',
						'autoproto_out'		=> 'any',
						'agateway_in'		=> 'default',
						'agateway_out'		=> 'default',
						);

		foreach ($select_options as $s_option => $s_default) {
			$s_choices = ${"options_$s_option"} ?? NULL;	// the aliases have none: pfb_adv_alias_field_errors() refuses what the rules cannot use (issue #5979)
			if (!isset($_POST[$s_option])) {
				// do nothing
			}
			elseif (is_array($_POST[$s_option])) {
				$_POST[$s_option] = $s_default;
			}
			elseif ($s_choices !== NULL && !array_key_exists($_POST[$s_option], $s_choices)) {
				$_POST[$s_option] = $s_default;
			}
		}

		// Validate Select field (array) options
		$select_options = array(	'countries4'	=> '',
						'countries6'	=> ''
						);

		foreach ($select_options as $s_option => $s_default) {
			if (!isset($_POST[$s_option])) {
				// do nothing
			}
			elseif (is_array($_POST[$s_option])) {
				foreach ($_POST[$s_option] as $post_option) {
					if (!array_key_exists($post_option, ${"options_$s_option"})) {
						$_POST[$s_option] = $s_default;
						break;
					}
				}
			}
			elseif (!array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
				$_POST[$s_option] = $s_default;
			}
		}

		// Validate Adv. In/Outbound firewall rules settings (issue #676, sibling of #636).
		// Existence + type are resolved from the configuration (pfb_alias_type), NOT is_alias()
		// (empty $aliastable cache here) nor alias_get_type() (reserved system tables would
		// wrongly pass) — see pfb_adv_alias_field_errors().
		foreach (pfb_adv_alias_field_errors($_POST) as $pfb_alias_error) {
			$input_errors[] = $pfb_alias_error;
		}

		// Validate Adv. firewall rule 'Protocol' setting
		if (!empty($_POST['autoports_in']) || !empty($_POST['autoaddr_in'])) {
			if (empty($_POST['autoproto_in']) || $_POST['autoproto_in'] == 'any') {
				$input_errors[] = pfb_text('rules.advanced.in.error.protocol');
			}
		}
		if (!empty($_POST['autoports_out']) || !empty($_POST['autoaddr_out'])) {
			if (empty($_POST['autoproto_out']) || $_POST['autoproto_out'] == 'any') {
				$input_errors[] = pfb_text('rules.advanced.out.error.protocol');
			}
		}

		// Validate if any Countries (v4/v6) are defined when Action is enabled.
		if ($_POST['action'] != 'Disabled' && !isset($_POST['countries4']) && !isset($_POST['countries6'])) {
			$input_errors[] = pfb_text('geoip.error.no_countries');
		}

		// Avoid creating a permit rule on WAN with 'any'
		if ($_POST['action'] == 'Permit_Inbound' || $_POST['action'] == 'Permit_Both') {
			$pfb_warning = FALSE;
			if ($_POST['autoproto_in'] == '' || $_POST['autoproto_in'] == 'any') {
				$pfb_warning = TRUE;
				$input_errors[] = pfb_text('rules.permit_wan.error.protocol');
			}
			if ($_POST['aliasports_in'] == '' && $_POST['aliasaddr_in'] == '') {
				$pfb_warning = TRUE;
				$input_errors[] = pfb_text('rules.permit_wan.error.destination');
			}
			if ($pfb_warning) {
				$input_errors[] = '';
				$input_errors[] = pfb_text('rules.permit_wan.error.warning');
				$input_errors[] = pfb_text('rules.permit_wan.error.impact');
			}
		}

		if (!$input_errors) {

			$pfb['geoipconfig']['countries4']		= implode(',', (array)$_POST['countries4'])		?: '';
			$pfb['geoipconfig']['countries6']		= implode(',', (array)$_POST['countries6'])		?: '';
			$pfb['geoipconfig']['action']			= $_POST['action']					?: '';
			$pfb['geoipconfig']['aliaslog']			= $_POST['aliaslog']					?: '';

			$pfb['geoipconfig']['autoaddrnot_in']		= pfb_filter($_POST['autoaddrnot_in'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['autoports_in']		= pfb_filter($_POST['autoports_in'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['aliasports_in']		= $_POST['aliasports_in']				?: '';
			$pfb['geoipconfig']['autoaddr_in']		= pfb_filter($_POST['autoaddr_in'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['autonot_in']		= pfb_filter($_POST['autonot_in'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['aliasaddr_in']		= $_POST['aliasaddr_in']				?: '';
			$pfb['geoipconfig']['autoproto_in']		= $_POST['autoproto_in']				?: 'any';
			$pfb['geoipconfig']['agateway_in']		= $_POST['agateway_in']					?: '';

			$pfb['geoipconfig']['autoaddrnot_out']		= pfb_filter($_POST['autoaddrnot_out'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['autoports_out']		= pfb_filter($_POST['autoports_out'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['aliasports_out']		= $_POST['aliasports_out']				?: '';
			$pfb['geoipconfig']['autoaddr_out']		= pfb_filter($_POST['autoaddr_out'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['autonot_out']		= pfb_filter($_POST['autonot_out'], PFB_FILTER_ON_OFF, 'Geoip');
			$pfb['geoipconfig']['aliasaddr_out']		= $_POST['aliasaddr_out']				?: '';
			$pfb['geoipconfig']['autoproto_out']		= $_POST['autoproto_out']				?: 'any';
			$pfb['geoipconfig']['agateway_out']		= $_POST['agateway_out']				?: '';

			config_set_path("installedpackages/{$conf_type}/config/0", $pfb['geoipconfig']);
			if (!pfb_dns_config_write_failed(write_config("[pfBlockerNG] save GeoIP [ {$continent_display} ] settings"))) {
				pfb_mark_pending_changes();	// applies on the next Update, not on save
				pfb_core_settings_changed(NULL, TRUE);	// Core reads these settings (issue #4031); a failure never undoes the save
				header("Location: /pfblockerng/pfblockerng_{$continent_en}.php");
				exit;
			}
			$input_errors[] = pfb_text('geoip.error.not_written');
		}
		if ($input_errors) {
			$pconfig = $_POST;	// Restore failed user-entered data
		}
	}
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.ip'), pfb_text('tab.geoip'), $continent_display);
$pglinks = array( '', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_ip.php',
		'/pfblockerng/pfblockerng_category.php?type=geoip', '@self');
$shortcut_section = 'pfblockerng';

include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

pfb_display_top_tabs('ip');

$tab_array = [
	[pfb_text('tab.geoip'), FALSE, '/pfblockerng/pfblockerng_category.php?type=geoip'],
	[pfb_text('tab.geoip.top_spammers'), $continent_display === 'Top Spammers', '/pfblockerng/pfblockerng_Top_Spammers.php'],
	[pfb_text('tab.geoip.africa'), $continent_display === 'Africa', '/pfblockerng/pfblockerng_Africa.php'],
	[pfb_text('tab.geoip.antarctica'), $continent_display === 'Antarctica', '/pfblockerng/pfblockerng_Antarctica.php'],
	[pfb_text('tab.geoip.asia'), $continent_display === 'Asia', '/pfblockerng/pfblockerng_Asia.php'],
	[pfb_text('tab.geoip.europe'), $continent_display === 'Europe', '/pfblockerng/pfblockerng_Europe.php'],
	[pfb_text('tab.geoip.north_america'), $continent_display === 'North America', '/pfblockerng/pfblockerng_North_America.php'],
	[pfb_text('tab.geoip.oceania'), $continent_display === 'Oceania', '/pfblockerng/pfblockerng_Oceania.php'],
	[pfb_text('tab.geoip.south_america'), $continent_display === 'South America', '/pfblockerng/pfblockerng_South_America.php'],
	[pfb_text('tab.geoip.proxy_and_satellite'), $continent_display === 'Proxy and Satellite', '/pfblockerng/pfblockerng_Proxy_and_Satellite.php'],
];
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

$form = new Form(pfb_text('common.save'));

$section = new Form_Section(pfb_text('geoip.continent.section', ['name' => $continent_display]));
$section->addInput(new Form_StaticText(
	pfb_text('common.links'),
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.alias') . '</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.rules') . '</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.logs') . '</a></small>'
));

$section->addInput(new Form_StaticText(
	pfb_text('geoip.notes.label'),
	pfb_country_credit() . '<br />'
	. pfb_text_html('geoip.notes.source', [], ['link' => '<a href="/pfblockerng/pfblockerng_ip.php">' . pfb_text_html('geoip.ip_tab') . '</a>']) . '<br />'
	. pfb_text_html('rules.guidelines') . ' '
	. pfb_geoip_doc_link()

	. '<hr style="height: 1px; border: none; background-color: #d6d6d6;"/>'

	. '<div id="Txtfld" tabindex="1" class="bg-info">'
	. pfb_text_html('geoip.notes.wan') . '<br />'
	. pfb_text_html('geoip.notes.wan.benefit') . '<br /><br />'
	. pfb_text_html('geoip.notes.permit') . '<br /><br />'
	. pfb_text_html('geoip.notes.source_definitions')
	. '</div>'

	. '<hr style="height: 1px; border: none; background-color: #d6d6d6;"/>'

	. pfb_text_html('geoip.countries.select')
));

$mmsg = pfb_country_credential_notice();
if ($mmsg !== '') {
	print_callout('<p><strong>' . htmlspecialchars($mmsg) . '</strong><br />'
		. '<a href="/pfblockerng/pfblockerng_ip.php">' . pfb_text_html('geoip.ip_tab') . '</a></p>', 'danger', '');
}

$group = new Form_Group('');
$group->add(new Form_Select(
	'countries4',
	NULL,
	$pconfig['countries4'],
	$options_countries4,
	TRUE
))->setHelp('&emsp;' . pfb_text_html('geoip.countries.ipv4'))->setAttribute('size', $options_countries4_cnt)
  ->setAttribute('style', 'overflow: auto;');

$group->add(new Form_Select(
	'countries6',
	NULL,
	$pconfig['countries6'],
	$options_countries6,
	TRUE
))->setHelp('&emsp;' . pfb_text_html('geoip.countries.ipv6'))->setAttribute('size', $options_countries6_cnt)
  ->setAttribute('style', 'overflow: auto;');

$section->add($group);
$form->add($section);

$action_txt = pfb_text_html('common.default', array('value' => pfb_text('common.disabled'))) . '
		<p>' . pfb_text_html('rules.action.help.order') . '</p>
		' . pfb_text_html('rules.guidelines') . '
		<div class="infoblock alert-info clearfix">
			<dl>
				<dt><strong>' . pfb_text_html('common.disabled') . '</strong></dt><dd>' . pfb_text_html('rules.action.help.disabled') . '</dd>
				<dt>' . pfb_text_html('rules.action.help.automatic.label') . '</dt><dd>' . pfb_text_html('geoip.action.help.automatic') . '
					' . pfb_text_html('geoip.action.help.direction') . '</dd>
				<dt>' . pfb_text_html('rules.action.help.alias.label') . '</dt><dd>' . pfb_text_html('geoip.action.help.alias') . '</dd>
			</dl>
			<p>' . pfb_text_html('geoip.action.help.lists') . '</p>
			<p>' . pfb_text_html('geoip.action.help.other_rules') . '</p>
			<p>' . pfb_text_html('rules.action.help.description') . '</p>
		</div>';

$section->addInput(new Form_Select(
	'action',
	pfb_text('rules.action.label'),
	$pconfig['action'],
	$options_action
))->setHelp($action_txt);

$section->addInput(new Form_Select(
	'aliaslog',
	pfb_text('rules.logging.label'),
	$pconfig['aliaslog'],
	$options_aliaslog
))->setHelp(pfb_text_html('common.default', array('value' => pfb_text('common.enabled'))) . '<br />
	' . pfb_text_html('rules.logging.help') . '<br />
	' . pfb_text_html('rules.logging.help.global'));

// Print Advanced Firewall Rule Settings (Inbound and Outbound) section
foreach (array(
	'in' => array(
		'title' => pfb_text('rules.advanced.in.title'),
		'name' => pfb_text_html('rules.advanced.in.name'),
		'customize' => pfb_text_html('rules.advanced.in.customize'),
		'invert' => pfb_text('rules.advanced.in.invert.label'),
		'invert_help' => pfb_text_html('rules.advanced.in.invert.help'),
		'address' => pfb_text('rules.advanced.in.address.label'),
		'address_help' => pfb_text_html('rules.advanced.in.address.help.invert'),
		'protocol_help' => pfb_text_html('rules.advanced.in.protocol.help'),
		'protocol_warning' => pfb_text_html('rules.advanced.in.protocol.help.warning'),
	),
	'out' => array(
		'title' => pfb_text('rules.advanced.out.title'),
		'name' => pfb_text_html('rules.advanced.out.name'),
		'customize' => pfb_text_html('rules.advanced.out.customize'),
		'invert' => pfb_text('rules.advanced.out.invert.label'),
		'invert_help' => pfb_text_html('rules.advanced.out.invert.help'),
		'address' => pfb_text('rules.advanced.out.address.label'),
		'address_help' => pfb_text_html('rules.advanced.out.address.help.invert'),
		'protocol_help' => pfb_text_html('rules.advanced.out.protocol.help'),
		'protocol_warning' => pfb_text_html('rules.advanced.out.protocol.help.warning'),
	),
) as $advmode => $texts) {

	$section = new Form_Section($texts['title'], "adv{$advmode}boundsettings", COLLAPSIBLE|SEC_CLOSED);
	$section->addInput(new Form_StaticText(
		NULL,
		'<p>' . pfb_text_html('rules.advanced.help') . '</p>
			<dl class="dl-horizontal">
				<dt>' . $texts['name'] . '</dt><dd>' . pfb_text_html('rules.advanced.help.any') . '</dd>
			</dl>
			<p>' . $texts['customize'] . '</p>'));

	$section->addInput(new Form_Checkbox(
		'autoaddrnot_' . $advmode,
		$texts['invert'],
		NULL,
		pfb_cfg_toggle_read($pconfig['autoaddrnot_' . $advmode]) === PfbToggle::On,
		'on'
	))->setHelp($texts['invert_help']);

	$group = new Form_Group(pfb_text('rules.advanced.port.group'));
	$group->add(new Form_Checkbox(
		'autoports_' . $advmode,
		pfb_text('rules.advanced.port.group'),
		NULL,
		pfb_cfg_toggle_read($pconfig['autoports_' . $advmode]) === PfbToggle::On,
		'on'
	))->setHelp(pfb_text_html('common.enable'))
	  ->setWidth(2);

	$group->add(new Form_Input(
		'aliasports_' . $advmode,
		pfb_text('rules.advanced.port.label'),
		'text',
		$pconfig["aliasports_{$advmode}"]
	))->setHelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=port">' . pfb_text_html('rules.advanced.aliases') . '</a><br />'
		. pfb_text_html('rules.advanced.port.help') . '<br />' . pfb_text_html('rules.advanced.port.help.name')
	)->setWidth(8);
	$section->add($group);

	$group = new Form_Group($texts['address']);
	$group->add(new Form_Checkbox(
		'autoaddr_' . $advmode,
		$texts['address'],
		NULL,
		pfb_cfg_toggle_read($pconfig["autoaddr_{$advmode}"]) === PfbToggle::On,
		'on'
	))->setHelp(pfb_text_html('common.enable'))->setWidth(1);

	$group->add(new Form_Checkbox(
		'autonot_' . $advmode,
		NULL,
		NULL,
		pfb_cfg_toggle_read($pconfig["autonot_{$advmode}"]) === PfbToggle::On,
		'on'
	))->setHelp(pfb_text_html('rules.advanced.invert'))->setWidth(1);

	$group->add(new Form_Input(
		'aliasaddr_' . $advmode,
		$texts['address'],
		'text',
		$pconfig['aliasaddr_' . $advmode]
	))->setHelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=ip">' . pfb_text_html('rules.advanced.aliases') . '</a><br />'
		. pfb_text_html('rules.advanced.address.help') . '<br />' . pfb_text_html('rules.advanced.address.help.name') . '<br />'
		. $texts['address_help']
	)->setWidth(8);
	$section->add($group);

	$group = new Form_Group(pfb_text('rules.advanced.protocol.label'));
	$group->add(new Form_Select(
		'autoproto_' . $advmode,
		NULL,
		$pconfig['autoproto_' . $advmode],
		$options_autoproto_in
	))->setHelp(pfb_text_html('rules.advanced.protocol.help.default') . '<br />' . $texts['protocol_help'] . '<br />
		<span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . $texts['protocol_warning']);
	$section->add($group);

	$group = new Form_Group(pfb_text('rules.advanced.gateway.label'));
	$group->add(pfb_name_select(
		'agateway_' . $advmode,
		NULL,
		(string) $pconfig['agateway_' . $advmode],
		$options_agateway_in
	))->setHelp(pfb_text_html('rules.advanced.gateway.help'));

	$section->add($group);
	$form->add($section);
}

print($form);
print_callout('<p>' . pfb_text_html('common.changes_applied') . '</p>');
?>

<script type="text/javascript">
//<![CDATA[

var pagetype = 'advanced';

// Auto-Complete for Adv. In/Out Address Select boxes
var plist = "<?=$ports_list?>";
var portsarray = plist.split(',');
var nlist = "<?=$networks_list?>";
var networksarray = nlist.split(',');

// Disable GeoIP/ASN Autocomplete as not required for the GeoIP Continent pages
var geoiparray = 'disabled';

events.push(function() {
	// Scroll to top of page and set focus to "Note" text.
	$('body').scrollTop(0);
	$('#Txtfld').focus();
});

//]]
</script>
<?=pfb_geoip_js_asset_render()?>
<?php include('foot.inc');?>
