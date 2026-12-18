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
		$input_errors[] = gettext('CrowdSec: the configuration could not be written, so these settings were not saved.');
	} else {
		$savemsg = pfb_apply_update_start('pfb_core_call');
		if ($savemsg === NULL) {
			header('Location: ' . PFB_CROWDSEC_PAGE);
			exit;
		}
		$settings = pfb_crowdsec_settings();
	}
}
// #4788, #4812: after a save, written or refused, the form shows what is stored; never the key or the captcha secret
if (!$pconfig) {
	foreach ($settings as $field => $value) {
		$pconfig[$field] = $value instanceof PfbToggle ? $value->toStored() : $value;
	}
	unset($pconfig['api_key'], $pconfig['captcha_secret']);
}
$key_stored = $settings['api_key'] !== '';
$captcha_secret_stored = $settings['captcha_secret'] !== '';

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('IP'), gettext('CrowdSec'), gettext('Settings'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_ip.php', PFB_CROWDSEC_PAGE, '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}
// #3977: a save whose apply Update Core did not start says why (the change stays pending)
if (!empty($savemsg)) {
	print_info_box(htmlspecialchars($savemsg), 'warning');
}

pfb_crowdsec_display_tabs(PFB_CROWDSEC_PAGE);

$form = new Form('Save');

$section = new Form_Section('CrowdSec Bouncer');
$section->addInput(new Form_Checkbox(
	'enable',
	'CrowdSec',
	gettext('Enable'),
	$pconfig['enable'] === 'on',
	'on'
))->setHelp('Block the addresses a remote CrowdSec Security Engine bans, on the selected interfaces, in both directions. Default: <strong>Disabled</strong>.'
		. '<div class="infoblock">Runs only while pfBlockerNG is enabled and this firewall has its own <strong>Bouncer API key</strong>.</div>');

$section->addInput(new Form_Input(
	'lapi_url',
	gettext('Remote LAPI URL'),
	'text',
	$pconfig['lapi_url'],
	['placeholder' => 'http://192.0.2.10:8080']
))->setHelp('The engine\'s Local API, <code>http://</code> or <code>https://</code>.');

$section->addInput(new Form_Input(
	'api_key',
	gettext('Bouncer API key'),
	'password',
	'',
	['placeholder' => $key_stored ? gettext('A key is stored: leave blank to keep it') : '', 'autocomplete' => 'new-password']
))->setHelp('On the engine, register this firewall with <code>cscli bouncers add &lt;name&gt;</code> and paste the key it prints. '
	. 'Each firewall needs its own key, which never leaves it. '
	. ($key_stored ? '<strong>A key is stored.</strong> Leave blank on Save to keep it.' : 'No key is stored.'));

$section->addInput(new Form_Select(
	'log_level',
	gettext('Log level'),
	$pconfig['log_level'],
	array_combine(PFB_CROWDSEC_LOG_LEVELS, PFB_CROWDSEC_LOG_LEVELS)
))->setHelp('Lowest severity of the CrowdSec messages in the system log, tagged <code>pfb_crowdsec</code>. Default: <code>info</code>.'
		. '<div class="infoblock"><p>pfSense keeps only lines at or above the log level in <strong>Status &gt; System Logs &gt; Settings</strong>, <code>notice</code> by default on CE 2.9 and Plus. To see <code>info</code> or <code>debug</code> lines, choose that level there too.</p>'
		. '<p>To send the pfSense logs to the engine, set up <strong>Status &gt; System Logs &gt; Settings &gt; Remote Logging</strong>. pfBlockerNG does not configure it.</p></div>')
  ->setAttribute('style', 'width: auto');
$form->add($section);

$section = new Form_Section('Firewall Rules');
$section->addInput(new Form_Checkbox(
	'rules_all_interfaces',
	gettext('All interfaces'),
	gettext('Enable'),
	$pconfig['rules_all_interfaces'] === 'on',
	'on'
))->setHelp('Apply the rules on every interface. Default: <strong>Enabled</strong>; uncheck to select the interfaces below.');

$section->addInput(new Form_Select(
	'rules_interfaces',
	gettext('Interface(s)'),
	pfb_csv_list($pconfig['rules_interfaces']),
	$interfaces,
	TRUE
))->setHelp('The interfaces the rules apply on when <strong>All interfaces</strong> is unchecked.')
  ->setAttribute('size', (string) max(1, min(10, count($interfaces))));

$section->addInput(new Form_Checkbox(
	'rules_log',
	gettext('Log blocked packets'),
	gettext('Enable'),
	$pconfig['rules_log'] === 'on',
	'on'
));

$section->addInput(new Form_Input(
	'rules_tag',
	gettext('Tag'),
	'text',
	$pconfig['rules_tag']
))->setHelp('Optional pf tag on the rules: up to 63 letters, digits, <code>_</code> or <code>-</code>.');

$section->addInput(new Form_Checkbox(
	'rule_v4',
	gettext('IPv4 rules'),
	gettext('Enable'),
	$pconfig['rule_v4'] === 'on',
	'on'
));

$section->addInput(new Form_Checkbox(
	'rule_v6',
	gettext('IPv6 rules'),
	gettext('Enable'),
	$pconfig['rule_v6'] === 'on',
	'on'
));
$form->add($section);

$section = new Form_Section('HAProxy AppSec');
$section->addInput(new Form_Input(
	'appsec_url',
	gettext('AppSec Engine URL (optional)'),
	'text',
	$pconfig['appsec_url'] ?? '',
	['placeholder' => 'http://192.0.2.10:7422']
))->setHelp('CrowdSec AppSec endpoint that inspects the HTTP requests not already blocked by IP address. Blank: check IP addresses only.'
		. '<div class="infoblock"><p>Used while CrowdSec and the <strong>HAProxy SPOA</strong> section of <a href="/pfblockerng/pfblockerng_ip.php#ip_spoa">IP &gt; General</a> are enabled. The engine gets, for each request:</p>'
		. '<ul>'
		. '<li>Its method, URL and HTTP version.</li>'
		. '<li>Its headers.</li>'
		. '<li>Its body, up to 50 KiB.</li>'
		. '</ul>'
		. '<p>After you enable or disable CrowdSec, or change a setting in this section, copy the snippets of the <strong>HAProxy SPOA</strong> section of <a href="/pfblockerng/pfblockerng_ip.php#ip_spoa">IP &gt; General</a> into HAProxy again.</p></div>');

$section->addInput(new Form_Input(
	'appsec_timeout',
	gettext('AppSec Timeout'),
	'text',
	$pconfig['appsec_timeout'] ?? PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT,
	['placeholder' => PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT]
))->setHelp('Longest wait for one AppSec check, from <code>50ms</code> to <code>30s</code>. Default: <code>500ms</code>.');

$section->addInput(new Form_Select(
	'appsec_failure_action',
	gettext('AppSec Failure Action'),
	$pconfig['appsec_failure_action'] ?? 'passthrough',
	['passthrough' => gettext('Passthrough (fail-open, recommended)'), 'deny' => gettext('Deny (fail-closed)')]
))->setHelp('What HAProxy does with a request when AppSec does not answer. Default: <strong>Passthrough (fail-open, recommended)</strong>; <strong>Deny (fail-closed)</strong> answers <code>403</code> while the engine restarts.')
  ->setAttribute('style', 'width: auto');

$form->add($section);

// #4767: CrowdSec's captcha decisions, served through Core's SPOA as CrowdSec's own HAProxy bouncer serves them
$section = new Form_Section('HAProxy Captcha');
$section->addInput(new Form_Select(
	'captcha_provider',
	gettext('Captcha provider'),
	$pconfig['captcha_provider'] ?? '',
	['' => gettext('None (answer a captcha decision with a ban)')] + PFB_CROWDSEC_CAPTCHA_PROVIDERS
))->setHelp('Service whose challenge a client must solve under a CrowdSec captcha decision. Default: <strong>None (answer a captcha decision with a ban)</strong>.'
		. '<div class="infoblock"><p>Used while the <strong>HAProxy SPOA</strong> section of <a href="/pfblockerng/pfblockerng_ip.php#ip_spoa">IP &gt; General</a> is enabled. A solved challenge lets the client through for 24 hours; a ban always wins. Addresses under a captcha decision are not blocked by the firewall, so that they reach HAProxy.</p>'
		. '<p>After you set or clear the provider, HAProxy serves the change only once you:</p>'
		. '<ol>'
		. '<li>Copy the three snippets of the <strong>HAProxy SPOA</strong> section of <a href="/pfblockerng/pfblockerng_ip.php#ip_spoa">IP &gt; General</a> again.</li>'
		. '<li>Replace the SPOE file, the backend and the frontend text in HAProxy with them.</li>'
		. '<li>Apply the HAProxy configuration.</li>'
		. '</ol></div>')
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Input(
	'captcha_site_key',
	gettext('Captcha site key'),
	'text',
	$pconfig['captcha_site_key'] ?? ''
))->setHelp('The public site key from the provider\'s dashboard.');

$section->addInput(new Form_Input(
	'captcha_secret',
	gettext('Captcha secret'),
	'password',
	'',
	['placeholder' => $captcha_secret_stored ? gettext('A secret is stored: leave blank to keep it for the same provider') : '', 'autocomplete' => 'new-password']
))->setHelp('The provider\'s secret key, used to check each answer. '
	. ($captcha_secret_stored ? '<strong>A secret is stored.</strong> Leave blank on Save to keep it.' : 'No secret is stored.')
	. '<div class="infoblock">The secret is sent only to the provider. HA sync does not copy it, and changing the provider, here or by HA sync, clears it.</div>');

$form->add($section);

print($form);
include('foot.inc');
?>
