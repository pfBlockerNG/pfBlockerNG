<?php
/*
 * pfblockerng_reputation_page.inc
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
 * The page IP > Reputation. The page pfblockerng_reputation.php that pfb_geoip_render_catalog() and pfb_build_reputation_tab() write sets the
 * variable below and loads this file.
 *
 * @var array<string, string> $options_ccexclude the countries, none before the first download of country data
 */

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb, $options_ccexclude;
pfb_global();

$pfb['repconfig'] = PfbConfig::readSection('installedpackages/pfblockerngreputation/config/0');

$pconfig = array();
$pconfig['enable_rep']		= $pfb['repconfig']['enable_rep'];
$pconfig['p24_max_var']		= $pfb['repconfig']['p24_max_var'];
$pconfig['enable_pdup']		= $pfb['repconfig']['enable_pdup'];
$pconfig['p24_pmax_var']	= $pfb['repconfig']['p24_pmax_var'];
$pconfig['enable_dedup']	= $pfb['repconfig']['enable_dedup'];
$pconfig['p24_dmax_var']	= $pfb['repconfig']['p24_dmax_var'];
$pconfig['ccwhite']		= $pfb['repconfig']['ccwhite'];
$pconfig['ccblack']		= $pfb['repconfig']['ccblack'];
$pconfig['ccexclude']		= explode(',', $pfb['repconfig']['ccexclude'] ?? '');
$pconfig['et_header']		= $pfb['repconfig']['et_header'];
$pconfig['etblock']		= explode(',', $pfb['repconfig']['etblock'] ?? '');
$pconfig['etmatch']		= explode(',', $pfb['repconfig']['etmatch'] ?? '');


// Select field options
$options_p24_max_var		= [ '5' => '5', '10' => '10', '15' => '15', '20' => '20', '25' => '25', '50' => '50' ];
$options_p24_pmax_var		= [ '50' => '50', '25' => '25', '20' => '20', '15' => '15', '10' => '10', '5' => '5' ];
$options_p24_dmax_var		= [ '5' => '5', '10' => '10', '15' => '15', '20' => '20', '25' => '25', '50' => '50' ];
$options_ccwhite		= [ 'ignore' => pfb_text('reputation.country.ignore'), 'match' => pfb_text('reputation.country.match') ];
$options_ccblack		= [ 'block' => pfb_text('reputation.country.block'), 'match' => pfb_text('reputation.country.match') ];
$options_et_categories		= [	'ET_Cnc'		=> 'ET CNC',
					'ET_Bot'		=> 'ET BOT',
					'ET_Spam'		=> 'ET SPAM',
					'ET_Drop'		=> 'ET DROP',
					'ET_Spywarecnc'		=> 'ET Spyware CNC',
					'ET_Onlinegaming'	=> 'ET Online Gaming',
					'ET_Drivebysrc'		=> 'ET DrivebySRC',
					'ET_Chatserver'		=> 'ET Chat Server',
					'ET_Tornode'		=> 'ET TOR Node',
					'ET_Compromised'	=> 'ET Compromised',
					'ET_P2Pnode'		=> 'ET P2P Node',
					'ET_Proxy'		=> 'ET Proxy',
					'ET_Ipcheck'		=> 'ET IP Check',
					'ET_Utility'		=> 'ET Utility',
					'ET_DDostarget'		=> 'ET DDOS Target',
					'ET_Scanner'		=> 'ET Scanner',
					'ET_Brute'		=> 'ET Brute',
					'ET_Fakeav'		=> 'ET Fake AV',
					'ET_Dyndns'		=> 'ET DYN DNS',
					'ET_Undesireable'	=> 'ET Undersireable',
					'ET_Abusedtld'		=> 'ET Abuse TLD',
					'ET_Selfsignedssl'	=> 'ET SelfSigned SSL',
					'ET_Blackhole'		=> 'ET Blackhole',
					'ET_RAS'		=> 'ET RAS',
					'ET_P2Pcnc'		=> 'ET P2P CNC',
					'ET_Sharedhosting'	=> 'ET Shared Hosting',
					'ET_Parking'		=> 'ET Parking',
					'ET_VPN'		=> 'ET VPN',
					'ET_Exesource'		=> 'ET EXE Source',
					'ET_Mobilecnc'		=> 'ET Mobile CNC',
					'ET_Mobilespyware'	=> 'ET Mobile Spyware',
					'ET_Skypenode'		=> 'ET Skype Node',
					'ET_Bitcoin'		=> 'ET Bitcoin',
					'ET_DDosattacker'	=> 'ET DDOS Attacker'
					];

$input_errors = array();

// Validate input fields and save
if ($_POST) {
	if (isset($_POST['save'])) {

		$_POST['et_header'] = pfb_sanitize_text(is_string($_POST['et_header'] ?? NULL) ? $_POST['et_header'] : '');	// issue #6449: a pasted name can end in a space
		if (!empty($_POST['et_header']) && preg_match("/\W/", $_POST['et_header'])) {
			$input_errors[] = pfb_text('reputation.et.header.error');
		}

		// Validate Select field options
		$select_options = array(	'p24_max_var'	=> '',
						'p24_pmax_var'	=> '',
						'p24_dmax_var'	=> '',
						'ccwhite'	=> '',
						'ccblack'	=> ''
					);

		foreach ($select_options as $s_option => $s_default) {
			if (!isset($_POST[$s_option])) {
				// do nothing
			}
			elseif (is_array($_POST[$s_option])) {
				$_POST[$s_option] = $s_default;
			}
			elseif (!array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
				$_POST[$s_option] = $s_default;
			}
		}

		// Validate Select field (array) options
		$select_options = array(	'ccexclude'	=> '',
						'etblock'	=> '',
						'etmatch'	=> ''
					);

		foreach ($select_options as $s_option => $s_default) {

			// Array to validate against
			if ($s_option == 'ccexclude') {
				$query = $options_ccexclude;
			} else {
				$query = $options_et_categories;
			}

			if (is_array($_POST[$s_option] ?? NULL)) {
				foreach ($_POST[$s_option] as $post_option) {
					if (!array_key_exists($post_option, $query)) {
						$_POST[$s_option] = $s_default;
						break;
					}
				}
			}
			elseif (!array_key_exists($_POST[$s_option] ?? '', $query)) {
				$_POST[$s_option] = $s_default;
			}
		}

		if (!$input_errors) {

			$pfb['repconfig']['enable_rep']		= pfb_filter($_POST['enable_rep'] ?? '', PFB_FILTER_ON_OFF, 'Rep');
			$pfb['repconfig']['p24_max_var']	= $_POST['p24_max_var']				?: '';
			$pfb['repconfig']['enable_pdup']	= pfb_filter($_POST['enable_pdup'] ?? '', PFB_FILTER_ON_OFF, 'Rep');
			$pfb['repconfig']['p24_pmax_var']	= $_POST['p24_pmax_var']			?: '';
			$pfb['repconfig']['enable_dedup']	= pfb_filter($_POST['enable_dedup'] ?? '', PFB_FILTER_ON_OFF, 'Rep');
			$pfb['repconfig']['p24_dmax_var']	= $_POST['p24_dmax_var']			?: '';
			$pfb['repconfig']['ccwhite']		= $_POST['ccwhite']				?: '';
			$pfb['repconfig']['ccblack']		= $_POST['ccblack']				?: '';
			$pfb['repconfig']['ccexclude']		= implode(',', (array)$_POST['ccexclude'])	?: '';
			$pfb['repconfig']['et_header']		= $_POST['et_header']				?: '';
			$pfb['repconfig']['etblock']		= implode(',', (array)$_POST['etblock'])	?: '';
			$pfb['repconfig']['etmatch']		= implode(',', (array)$_POST['etmatch'])	?: '';

			// Set flag to update ET IQRisk on the next update pass
			$pfb['repconfig']['et_update']	= 'enabled';

			PfbConfig::writeSection('installedpackages/pfblockerngreputation/config/0', $pfb['repconfig']);
			if (!pfb_dns_config_write_failed(write_config('[pfBlockerNG] save Reputation settings'))) {
				pfb_mark_pending_changes();	// applies on the next Update, not on save
				pfb_core_settings_changed(NULL, TRUE);	// Core reads these settings (issue #4031); a failure never undoes the save
				header('Location: /pfblockerng/pfblockerng_reputation.php');
				exit;
			}
			$input_errors[] = pfb_text('reputation.error.not_written');
		}
		if ($input_errors) {
			// Restore failed user-entered data. A browser sends nothing for a box that is not ticked or a list with nothing selected.
			$pconfig = $_POST + array_map(static fn($stored) => is_array($stored) ? [] : '', $pconfig);
		}
	}
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.ip'), pfb_text('tab.reputation'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_ip.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

pfb_display_ip_tabs('reputation');
pfb_print_pending_changes_box();

$form = new Form(pfb_text('common.save'));

$section = new Form_Section(pfb_text('reputation.section'));
$section->addInput(new Form_StaticText(
	pfb_text('common.links'),
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.alias') . '</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.rules') . '</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.logs') . '</a></small>'
));

$section->addInput(new Form_StaticText(
	pfb_text('reputation.help.label'),
	pfb_text_html('reputation.help')
	. '<div class="infoblock">'
	. '<p>' . pfb_text_html('reputation.help.example') . '</p>'
	. '<p><span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . pfb_text_html('reputation.help.warning') . '</p>'
	. '<p>' . pfb_text_html('reputation.help.lists') . '</p>'
	. '<p>' . pfb_text_html('reputation.help.geoip') . '</p>'
	. '<p>' . pfb_text_html('reputation.help.countries') . '</p>'
	. '</div>'
));
$form->add($section);

$section = new Form_Section(pfb_text('reputation.individual.section'));
$section->addInput(new Form_Checkbox(
	'enable_rep',
	pfb_text('reputation.max.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_rep']) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('reputation.max.help'));

$section->addInput(new Form_Select(
	'p24_max_var',
	pfb_text('reputation.max_setting.label'),
	$pconfig['p24_max_var'],
	$options_p24_max_var
))->setHelp(pfb_text_html('common.default', array('value' => '5')) . '<br />' . pfb_text_html('reputation.max_setting.help'));
$form->add($section);

$section = new Form_Section(pfb_text('reputation.collective.section'));
$section->addInput(new Form_StaticText(
	NULL,
	'<p>' . pfb_text_html('reputation.collective.help') . '</p>'
	. '<div class="infoblock">'
	. '<ul>'
	. '<li>' . pfb_text_html('reputation.collective.help.pmax') . '</li>'
	. '<li>' . pfb_text_html('reputation.collective.help.dmax') . '</li>'
	. '</ul>'
	. '<p>' . pfb_text_html('reputation.collective.help.block') . '</p>'
	. '</div>'
));
$section->addInput(new Form_Checkbox(
	'enable_pdup',
	pfb_text('reputation.pmax.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_pdup']) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('reputation.pmax.help'));

$section->addInput(new Form_Select(
	'p24_pmax_var',
	pfb_text('reputation.pmax_setting.label'),
	$pconfig['p24_pmax_var'],
	$options_p24_pmax_var
))->setHelp(pfb_text_html('common.default', array('value' => '50')) . '<br />' . pfb_text_html('reputation.collective_setting.help'));

$section->addInput(new Form_Checkbox(
	'enable_dedup',
	pfb_text('reputation.dmax.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_dedup']) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('reputation.dmax.help'));

$section->addInput(new Form_Select(
	'p24_dmax_var',
	pfb_text('reputation.dmax_setting.label'),
	$pconfig['p24_dmax_var'],
	$options_p24_dmax_var
))->setHelp(pfb_text_html('common.default', array('value' => '5')) . '<br />' . pfb_text_html('reputation.collective_setting.help'));
$form->add($section);

$section = new Form_Section(pfb_text('reputation.country.section'));
$section->addInput(new Form_StaticText(
	NULL,
	'<p>' . pfb_text_html('reputation.country.help') . '</p>'
	. '<div class="infoblock">'
	. '<ul>'
	. '<li>' . pfb_text_html('reputation.country.help.ignore') . '</li>'
	. '<li>' . pfb_text_html('reputation.country.help.block') . '</li>'
	. '<li>' . pfb_text_html('reputation.country.help.match') . '</li>'
	. '</ul>'
	. '<p>' . pfb_text_html('reputation.country.help.actions') . '</p>'
	. '<p>' . pfb_text_html('reputation.country.help.match_time') . '</p>'
	. '<p>' . pfb_text_html('reputation.country.help.match_group') . '</p>'
	. '<ul>'
	. '<li>' . pfb_text_html('reputation.country.help.file_excluded', [],
		['file' => '<code style="overflow-wrap:anywhere">/var/db/pfblockerng/core/match/generated/pfB_Match_Exempt_v4.txt</code>']) . '</li>'
	. '<li>' . pfb_text_html('reputation.country.help.file_feed', [],
		['file' => '<code style="overflow-wrap:anywhere">/var/db/pfblockerng/core/match/generated/pfB_Match_Rep_&lt;Name&gt;_v4.txt</code>']) . '</li>'
	. '</ul>'
	. '<p>' . pfb_text_html('reputation.country.help.note') . '</p>'
	. '</div>'
));

$section->addInput(new Form_Select(
	'ccwhite',
	pfb_text('reputation.ccwhite.label'),
	$pconfig['ccwhite'],
	$options_ccwhite
))->setHelp(pfb_text_html('common.default', array('value' => pfb_text('reputation.country.ignore'))) . '<br />' . pfb_text_html('reputation.ccwhite.help'));

$section->addInput(new Form_Select(
	'ccblack',
	pfb_text('reputation.ccblack.label'),
	$pconfig['ccblack'],
	$options_ccblack
))->setHelp(pfb_text_html('common.default', array('value' => pfb_text('reputation.country.block'))) . '<br />' . pfb_text_html('reputation.ccblack.help'));

if ($options_ccexclude !== array()) {
	$section->addInput(new Form_Select(
		'ccexclude',
		pfb_text('reputation.country.exclusion.label'),
		$pconfig['ccexclude'],
		$options_ccexclude,
		TRUE
	))->setHelp(pfb_text_html('reputation.country.exclusion.help') . '<br />
		' . pfb_text_html('geoip.countries.select'))
	  ->setAttribute('size', '20')
	  ->setAttribute('style', 'overflow: auto;');
}
$form->add($section);

$section = new Form_Section(pfb_text('reputation.et.section'), 'Proofpointsettings', COLLAPSIBLE|SEC_CLOSED);
$section->addInput(new Form_StaticText(
	pfb_text('reputation.et.help.label'),
	'<p>' . pfb_text_html('reputation.et.help') . '</p>'
	. '<p>' . pfb_text_html('reputation.et.help.url') . '</p>'
	. '<p><code style="overflow-wrap:anywhere">https://rules.emergingthreatspro.com/XXXXXXXXXXXXXXXX/reputation/iprepdata.txt.gz</code></p>'
	. '<p>' . pfb_text_html('reputation.et.help.format', [],
		['link' => '<a target="_blank" rel="noopener noreferrer" href="https://www.proofpoint.com/us/solutions/products/threat-intelligence">Proofpoint IQRisk</a>']) . '</p>'
	. '<p>' . pfb_text_html('reputation.et.help.match') . '</p>'
	. '<p><code style="overflow-wrap:anywhere">/var/db/pfblockerng/core/match/generated/pfB_Match_ET_v4.txt</code></p>'
	. '<p>' . pfb_text_html('reputation.et.help.lists') . '</p>'
	. '<p><code style="overflow-wrap:anywhere">/var/db/pfblockerng/core/ET</code></p>'
));

$section->addInput(new Form_Input(
	'et_header',
	pfb_text('reputation.et.header.label'),
	'text',
	$pconfig['et_header'],
	['placeholder' => pfb_text('reputation.et.header.placeholder')]
))->setHelp(pfb_text_html('reputation.et.header.help'));

$section->addInput(new Form_Select(
	'etblock',
	pfb_text('reputation.et.block.label'),
	$pconfig['etblock'],
	$options_et_categories,
	TRUE
))->setHelp(pfb_text_html('reputation.et.block.help'))
  ->setAttribute('size', '35')
  ->setAttribute('style', 'overflow: auto;');

$section->addInput(new Form_Select(
	'etmatch',
	pfb_text('reputation.et.match.label'),
	$pconfig['etmatch'],
	$options_et_categories,
	TRUE
))->setHelp(pfb_text_html('reputation.et.match.help'))
  ->setAttribute('size', '35')
  ->setAttribute('style', 'overflow: auto;');

$form->add($section);
print($form);
print_callout('<p>' . pfb_text_html('common.changes_applied') . '</p>');
?>
<?php include('foot.inc');?>
