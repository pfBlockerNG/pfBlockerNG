<?php
/*
 * pfblockerng_crowdsec.php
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

// The CrowdSec subtab's Settings subtab (docs/specs/crowdsec-integration.md, D2-D4). The bouncer key is never rendered back.

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

$interfaces = get_configured_interface_with_descr();
$settings = pfb_crowdsec_settings();

$pconfig = array();
$input_errors = array();
if ($_POST && isset($_POST['save'])) {
	$checked = pfb_crowdsec_validate($_POST, (string) $settings['api_key'], array_map('strval', array_keys($interfaces)),
	    (string) $settings['captcha_secret'], (string) $settings['captcha_provider']);
	$input_errors = $checked['errors'];
	if ($input_errors) {
		// Show what was posted again, for correction; never the key or the captcha secret
		$pconfig = array_diff_key($checked['values'], array('api_key' => '', 'captcha_secret' => ''));
		$pconfig['rules_interfaces'] = implode(',', array_filter((array) ($_POST['rules_interfaces'] ?? array()), 'is_string'));
	} elseif (!pfb_crowdsec_save($checked['values'])) {
		$input_errors[] = pfb_text('crowdsec.error.not_written');
	} else {
		header('Location: ' . PFB_CROWDSEC_PAGE);
		exit;
	}
}
// #4812: after a refused write the form shows what is stored; never the key or the captcha secret
if (!$pconfig) {
	foreach ($settings as $field => $value) {
		$pconfig[$field] = $value instanceof PfbToggle ? $value->toStored() : $value;
	}
	unset($pconfig['api_key'], $pconfig['captcha_secret']);
}
$key_stored = $settings['api_key'] !== '';
$captcha_secret_stored = $settings['captcha_secret'] !== '';

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.ip'), pfb_text('tab.crowdsec'), pfb_text('tab.settings'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_ip.php', PFB_CROWDSEC_PAGE, '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

pfb_crowdsec_display_tabs(PFB_CROWDSEC_PAGE);

// The page that holds the HAProxy SPOA section
$spoa = '<a href="/pfblockerng/pfblockerng_ip.php#ip_spoa">' . pfb_text_html('crowdsec.spoa.link') . '</a>';

$form = new Form(pfb_text('common.save'));

$section = new Form_Section(pfb_text('crowdsec.section.bouncer'));
$section->addInput(new Form_Checkbox(
	'enable',
	'CrowdSec',
	pfb_text('common.enable'),
	$pconfig['enable'] === 'on',
	'on'
))->setHelp(pfb_text_html('crowdsec.enable.help')
		. '<div class="infoblock">' . pfb_text_html('crowdsec.enable.help.requires') . '</div>');

$section->addInput(new Form_Input(
	'lapi_url',
	pfb_text('crowdsec.lapi_url.label'),
	'text',
	$pconfig['lapi_url'],
	['placeholder' => 'http://192.0.2.10:8080']
))->setHelp(pfb_text_html('crowdsec.lapi_url.help'));

$section->addInput(new Form_Input(
	'api_key',
	pfb_text('crowdsec.api_key.label'),
	'password',
	'',
	['placeholder' => $key_stored ? pfb_text('crowdsec.api_key.placeholder') : '', 'autocomplete' => 'new-password']
))->setHelp(pfb_text_html('crowdsec.api_key.help') . ' '
	. pfb_text_html('crowdsec.api_key.help.own') . ' '
	. ($key_stored ? pfb_text_html('crowdsec.api_key.stored') : pfb_text_html('crowdsec.api_key.none')));

$section->addInput(new Form_Select(
	'log_level',
	pfb_text('crowdsec.log_level.label'),
	$pconfig['log_level'],
	array_combine(PFB_CROWDSEC_LOG_LEVELS, PFB_CROWDSEC_LOG_LEVELS)
))->setHelp(pfb_text_html('crowdsec.log_level.help')
		. '<div class="infoblock"><p>' . pfb_text_html('crowdsec.log_level.help.pfsense') . '</p>'
		. '<p>' . pfb_text_html('crowdsec.log_level.help.remote') . '</p></div>')
  ->setAttribute('style', 'width: auto');
$form->add($section);

$section = new Form_Section(pfb_text('crowdsec.section.rules'));
$section->addInput(new Form_Checkbox(
	'rules_all_interfaces',
	pfb_text('crowdsec.rules_all_interfaces.label'),
	pfb_text('common.enable'),
	$pconfig['rules_all_interfaces'] === 'on',
	'on'
))->setHelp(pfb_text_html('crowdsec.rules_all_interfaces.help'));

$section->addInput(new Form_Select(
	'rules_interfaces',
	pfb_text('crowdsec.rules_interfaces.label'),
	pfb_csv_list($pconfig['rules_interfaces']),
	$interfaces,
	TRUE
))->setHelp(pfb_text_html('crowdsec.rules_interfaces.help'))
  ->setAttribute('size', (string) max(1, min(10, count($interfaces))));

$section->addInput(new Form_Checkbox(
	'rules_log',
	pfb_text('crowdsec.rules_log.label'),
	pfb_text('common.enable'),
	$pconfig['rules_log'] === 'on',
	'on'
));

$section->addInput(new Form_Input(
	'rules_tag',
	pfb_text('crowdsec.rules_tag.label'),
	'text',
	$pconfig['rules_tag']
))->setHelp(pfb_text_html('crowdsec.rules_tag.help'));

$section->addInput(new Form_Checkbox(
	'rule_v4',
	pfb_text('crowdsec.rule_v4.label'),
	pfb_text('common.enable'),
	$pconfig['rule_v4'] === 'on',
	'on'
));

$section->addInput(new Form_Checkbox(
	'rule_v6',
	pfb_text('crowdsec.rule_v6.label'),
	pfb_text('common.enable'),
	$pconfig['rule_v6'] === 'on',
	'on'
));
$form->add($section);

$section = new Form_Section(pfb_text('crowdsec.section.appsec'));
$section->addInput(new Form_Input(
	'appsec_url',
	pfb_text('crowdsec.appsec_url.label'),
	'text',
	$pconfig['appsec_url'] ?? '',
	['placeholder' => 'http://192.0.2.10:7422']
))->setHelp(pfb_text_html('crowdsec.appsec_url.help')
		. '<div class="infoblock"><p>' . pfb_text_html('crowdsec.appsec_url.help.used', array(), array('link' => $spoa)) . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('crowdsec.appsec_url.help.request') . '</li>'
		. '<li>' . pfb_text_html('crowdsec.appsec_url.help.headers') . '</li>'
		. '<li>' . pfb_text_html('crowdsec.appsec_url.help.body') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('crowdsec.appsec_url.help.after', array(), array('link' => $spoa)) . '</p></div>');

$section->addInput(new Form_Input(
	'appsec_timeout',
	pfb_text('crowdsec.appsec_timeout.label'),
	'text',
	$pconfig['appsec_timeout'] ?? PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT,
	['placeholder' => PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT]
))->setHelp(pfb_text_html('crowdsec.appsec_timeout.help'));

$section->addInput(new Form_Select(
	'appsec_failure_action',
	pfb_text('crowdsec.appsec_failure_action.label'),
	$pconfig['appsec_failure_action'] ?? 'passthrough',
	['passthrough' => pfb_text('crowdsec.appsec_failure_action.passthrough'), 'deny' => pfb_text('crowdsec.appsec_failure_action.deny')]
))->setHelp(pfb_text_html('crowdsec.appsec_failure_action.help'))
  ->setAttribute('style', 'width: auto');

$form->add($section);

// #4767: CrowdSec's captcha decisions, served through Core's SPOA as CrowdSec's own HAProxy bouncer serves them
$section = new Form_Section(pfb_text('crowdsec.section.captcha'));
$section->addInput(new Form_Select(
	'captcha_provider',
	pfb_text('crowdsec.captcha_provider.label'),
	$pconfig['captcha_provider'] ?? '',
	['' => pfb_text('crowdsec.captcha_provider.none')] + PFB_CROWDSEC_CAPTCHA_PROVIDERS
))->setHelp(pfb_text_html('crowdsec.captcha_provider.help')
		. '<div class="infoblock"><p>' . pfb_text_html('crowdsec.captcha_provider.help.used', array(), array('link' => $spoa)) . '</p>'
		. '<p>' . pfb_text_html('crowdsec.captcha_provider.help.after') . '</p>'
		. '<ol>'
		. '<li>' . pfb_text_html('crowdsec.captcha_provider.help.copy', array(), array('link' => $spoa)) . '</li>'
		. '<li>' . pfb_text_html('crowdsec.captcha_provider.help.replace') . '</li>'
		. '<li>' . pfb_text_html('crowdsec.captcha_provider.help.apply') . '</li>'
		. '</ol></div>')
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Input(
	'captcha_site_key',
	pfb_text('crowdsec.captcha_site_key.label'),
	'text',
	$pconfig['captcha_site_key'] ?? ''
))->setHelp(pfb_text_html('crowdsec.captcha_site_key.help'));

$section->addInput(new Form_Input(
	'captcha_secret',
	pfb_text('crowdsec.captcha_secret.label'),
	'password',
	'',
	['placeholder' => $captcha_secret_stored ? pfb_text('crowdsec.captcha_secret.placeholder') : '', 'autocomplete' => 'new-password']
))->setHelp(pfb_text_html('crowdsec.captcha_secret.help') . ' '
	. ($captcha_secret_stored ? pfb_text_html('crowdsec.captcha_secret.stored') : pfb_text_html('crowdsec.captcha_secret.none'))
	. '<div class="infoblock">' . pfb_text_html('crowdsec.captcha_secret.help.sync') . '</div>');

$form->add($section);

print($form);
include('foot.inc');
?>
