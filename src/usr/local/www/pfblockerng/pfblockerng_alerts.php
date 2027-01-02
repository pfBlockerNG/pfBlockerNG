<?php
/*
 * pfblockerng_alerts.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Parts based on works from Snort_alerts.php
 * Copyright (c) 2016 Bill Meeks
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

require_once('util.inc');
require_once('guiconfig.inc');

$stats_data = isset($_GET['stats_data']);
if ($stats_data) {
	header('Content-Type: application/json; charset=utf-8');
	header('Cache-Control: no-store');
	if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
		header('Allow: GET');
		http_response_code(405);
		echo json_encode(['error' => ['code' => 'method_not_allowed', 'message' => 'Statistics require a GET request.']]);
		exit;
	}
	if ($_GET['stats_data'] !== '1' || !in_array($_GET['view'] ?? NULL, ['dnsbl_stat', 'dnsbl_reply_stat'], TRUE)) {
		http_response_code(400);
		echo json_encode(['error' => ['code' => 'invalid_view', 'message' => 'Unsupported statistics view.']]);
		exit;
	}
}
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng_stats.inc');

global $g, $pfb;
pfb_global();

// Alerts tab customizations
$aglobal_array = array(	'pfbunicnt' => 200, 'pfbdenycnt' => 25, 'pfbpermitcnt' => 25, 'pfbmatchcnt' => 25,
			'pfbdnscnt' => 25, 'pfbdnsreplycnt' => 200,
			'ipfilterlimitentries' => 100, 'dnsblfilterlimitentries' => 100, 'dnsfilterlimitentries' => 100); 

$pfb['aglobal'] = PfbConfig::readSection('installedpackages/pfblockerngglobal');

// issue #2123: the ON default and the stored vocabulary now live in the registry
// (ADR-29) instead of this page. PfbConfig::read() applies the default only for a
// genuinely absent key, so an operator's unchecked '' still reads Off.
$alertrefresh	= PfbConfig::read('global/alertrefresh');
$pfbpageload	= $pfb['aglobal']['pfbpageload']	!= ''	? $pfb['aglobal']['pfbpageload']	: 'unified';
$pfbmaxtable	= $pfb['aglobal']['pfbmaxtable']	!= ''	? $pfb['aglobal']['pfbmaxtable']	: '1000';
$pfbreplytypes	= pfb_csv_list($pfb['aglobal']['pfbreplytypes'] ?? NULL);
$pfbreplyrec	= pfb_csv_list($pfb['aglobal']['pfbreplyrec'] ?? NULL);

// Unified Log - Light/Dark Theme colour keys: one registry drives the read defaults, the
// save loops, and the render loops below. 'upstream' reads with null-coalescing because it
// was added after the rest -- an existing config predating it lacks the key, so a plain
// `?:` would warn on the missing offset; the other keys have always been present.
$uni_defaults = array(
	'block'    => array('light_default' => '#FFF9C4', 'dark_default' => '#665E17', 'light_help' => pfb_text_html('reports.color.ip_block'),       'dark_help' => pfb_text_html('reports.color.ip_block'),       'gated' => FALSE, 'safe_read' => FALSE),
	'permit'   => array('light_default' => '#80CBC4', 'dark_default' => '#2D6560', 'light_help' => pfb_text_html('reports.color.ip_permit'),      'dark_help' => pfb_text_html('reports.color.ip_permit'),      'gated' => FALSE, 'safe_read' => FALSE),
	'match'    => array('light_default' => '#B3E5FC', 'dark_default' => '#336279', 'light_help' => pfb_text_html('reports.color.ip_match'),       'dark_help' => pfb_text_html('reports.color.ip_match'),       'gated' => FALSE, 'safe_read' => FALSE),
	'dnsbl'    => array('light_default' => '#EF9A9A', 'dark_default' => '#B81717', 'light_help' => pfb_text_html('reports.color.dnsbl_block'),    'dark_help' => pfb_text_html('reports.color.dnsbl_block'),    'gated' => TRUE,  'safe_read' => FALSE),
	'upstream' => array('light_default' => '#CE93D8', 'dark_default' => '#9C27B0', 'light_help' => pfb_text_html('reports.color.upstream_block'), 'dark_help' => pfb_text_html('reports.color.upstream_block'), 'gated' => TRUE,  'safe_read' => TRUE),
	'reply'    => array('light_default' => '#E8E8E8', 'dark_default' => '#54585E', 'light_help' => pfb_text_html('reports.color.dns_reply_resolver'), 'dark_help' => pfb_text_html('reports.color.dns_reply_resolver'), 'gated' => TRUE, 'safe_read' => FALSE),
);

foreach ($uni_defaults as $u_type => $u_cfg) {
	$u_light = "uni{$u_type}";
	$u_dark  = "uni{$u_type}2";
	if ($u_cfg['safe_read']) {
		// issue #1792: pfb_is_empty, not ?: -- a stored colour of literally
		// '0' is the user's (odd) value, not an absence.
		$pfb[$u_light]	= pfb_is_empty($pfb['aglobal'][$u_light] ?? NULL) ? $u_cfg['light_default'] : $pfb['aglobal'][$u_light];
		$pfb[$u_dark]	= pfb_is_empty($pfb['aglobal'][$u_dark] ?? NULL) ? $u_cfg['dark_default'] : $pfb['aglobal'][$u_dark];
	} else {
		$pfb[$u_light]	= $pfb['aglobal'][$u_light]		?: $u_cfg['light_default'];
		$pfb[$u_dark]	= $pfb['aglobal'][$u_dark]		?: $u_cfg['dark_default'];
	}
}

// Same source and missing-file fallback as head.inc. strpos(..., 'dark') === 0
// is falsy, so !== FALSE is required.
$pfb_webgui_css = pfb_effective_webguicss($user_settings ?? null);
$pfb_webgui_dark = strpos($pfb_webgui_css, 'dark') !== FALSE;

$pfbchartcnt	= $pfb['aglobal']['pfbchartcnt']		?: '24';
$pfbchartstyle	= $pfb['aglobal']['pfbchartstyle']		?: 'twotone';
$pfbchart1	= $pfb['aglobal']['pfbchart1']			?: '#0C6197';
$pfbchart2	= $pfb['aglobal']['pfbchart2']			?: '#7A7A7A';
$pfbblockstat	= pfb_csv_list($pfb['aglobal']['pfbblockstat'] ?? NULL);
$pfbpermitstat	= pfb_csv_list($pfb['aglobal']['pfbpermitstat'] ?? NULL);
$pfbmatchstat	= pfb_csv_list($pfb['aglobal']['pfbmatchstat'] ?? NULL);
$pfbdnsblstat	= pfb_csv_list($pfb['aglobal']['pfbdnsblstat'] ?? NULL);
$pfbdnsblreplystat = pfb_csv_list($pfb['aglobal']['pfbdnsblreplystat'] ?? NULL);

// issue #1497: explicit assignments (was a ${"$type"} variable-variable loop
// over $aglobal_array) -- PHPStan can't trace a variable-variable target, so
// every read of these 9 names was flagged as undefined despite always being
// set here. $aglobal_array itself stays (the save-handler loop below at
// ~line 592 is a separate consumer that still iterates it).
$pfbunicnt               = $pfb['aglobal']['pfbunicnt']               != '' ? $pfb['aglobal']['pfbunicnt']               : $aglobal_array['pfbunicnt'];
$pfbdenycnt              = $pfb['aglobal']['pfbdenycnt']              != '' ? $pfb['aglobal']['pfbdenycnt']              : $aglobal_array['pfbdenycnt'];
$pfbpermitcnt            = $pfb['aglobal']['pfbpermitcnt']            != '' ? $pfb['aglobal']['pfbpermitcnt']            : $aglobal_array['pfbpermitcnt'];
$pfbmatchcnt             = $pfb['aglobal']['pfbmatchcnt']             != '' ? $pfb['aglobal']['pfbmatchcnt']             : $aglobal_array['pfbmatchcnt'];
$pfbdnscnt               = $pfb['aglobal']['pfbdnscnt']               != '' ? $pfb['aglobal']['pfbdnscnt']              : $aglobal_array['pfbdnscnt'];
$pfbdnsreplycnt          = $pfb['aglobal']['pfbdnsreplycnt']          != '' ? $pfb['aglobal']['pfbdnsreplycnt']          : $aglobal_array['pfbdnsreplycnt'];
$ipfilterlimitentries    = $pfb['aglobal']['ipfilterlimitentries']    != '' ? $pfb['aglobal']['ipfilterlimitentries']    : $aglobal_array['ipfilterlimitentries'];
$dnsblfilterlimitentries = $pfb['aglobal']['dnsblfilterlimitentries'] != '' ? $pfb['aglobal']['dnsblfilterlimitentries'] : $aglobal_array['dnsblfilterlimitentries'];
$dnsfilterlimitentries   = $pfb['aglobal']['dnsfilterlimitentries']   != '' ? $pfb['aglobal']['dnsfilterlimitentries']   : $aglobal_array['dnsfilterlimitentries'];

$alert_view	= 'alert';
$alert_filters	= '';	// whose filter fields the page shows: 'reply', 'unified' or, as '', those of IP and DNSBL
$alert_summary	= FALSE;
// The 'Collect Alert Statistics' block below (reached only when $alert_summary
// is TRUE) always assigns this fresh; the stats-render section far below reads
// it only under the identical $alert_summary condition. PHPStan can't trace
// that two separate `if ($alert_summary)` blocks thousands of lines apart
// agree, so this default keeps both reads provably defined without changing
// which branch runs.
$alert_stats	= array();
$active		= array('alerts' => TRUE, 'unified' => FALSE, 'ip_block' => FALSE, 'ip_permit' => FALSE, 'ip_match' => FALSE,
			'dnsbl' => FALSE, 'reply' => FALSE, 'dnsbl_reply_stat' => FALSE);

// Initialize filterfieldsarray
$filterfieldsarray	= array();
$filterfieldsarray[0]	= array();
foreach (array(0,2,6,7,8,9,10,12,13,15,16,17,18,99) as $field_0) {
	$filterfieldsarray[0][$field_0] = '';
}

$filterfieldsarray[1]	= array();
foreach (array(2,7,8,13,15,17,19,20,21,22,23,24,99) as $field_1) {
	$filterfieldsarray[1][$field_1] = '';
}

$filterfieldsarray[2]	= array();
foreach (array(81,82,83,84,85,86,87,88,89,90,91,92) as $field_2) {
	$filterfieldsarray[2][$field_2] = '';
}
$filterfieldsempty	= $filterfieldsarray;

// Core's log of the view, set by the view handler below and read through Core in the stats section much later
$alert_log = '';

if (isset($_GET) && isset($_GET['view']) || isset($_REQUEST) && isset($_REQUEST['alert_view'])) {
	switch($_GET['view'] != '' ? $_GET['view'] : $_REQUEST['alert_view']) {
		case 'dnsbl_stat':
			$alert_view	= 'dnsbl_stat';
			$alert_log	= $pfb['dnslog'];
			$active		= array('dnsbl' => TRUE);
			break;
		case 'dnsbl_reply_stat':
			$alert_view	= 'dnsbl_reply_stat';
			$alert_log	= $pfb['dnsreplylog'];
			$active		= array('dnsbl_reply_stat' => TRUE);
			break;
		case 'ip_block_stat':
			$alert_view	= 'ip_block_stat';
			$alert_log	= $pfb['ip_blocklog'];
			$active		= array('ip_block' => TRUE);
			break;
		case 'ip_permit_stat':
			$alert_view	= 'ip_permit_stat';
			$alert_log	= $pfb['ip_permitlog'];
			$active		= array('ip_permit' => TRUE);
			break;
		case 'ip_match_stat':
			$alert_view	= 'ip_match_stat';
			$alert_log	= $pfb['ip_matchlog'];
			$active		= array('ip_match' => TRUE);
			break;
		case 'reply':
			$alert_view	= 'reply';
			$alert_log	= $pfb['dnsreplylog'];
			$alert_filters	= 'reply';
			$active		= array('reply' => TRUE);
			break;
		case 'unified':
			$alert_view	= 'unified';
			$alert_log	= $pfb['unilog'];
			$alert_filters	= 'unified';
			$active		= array('unified' => TRUE);
			break;
		default:
			$alert_view	= 'alert';
			$alert_log	= '';
			$alert_filters	= '';
			$active		= array('alerts' => TRUE, 'unified' => FALSE, 'ip_block' => FALSE, 'ip_permit' => FALSE, 'ip_match' => FALSE,
						'dnsbl' => FALSE, 'reply' => FALSE, 'dnsbl_reply_stat' => FALSE);
			break;
	}

	if (!in_array($alert_view, array('reply', 'unified', 'alert'))) {
		$alert_summary = TRUE;
	}
}

// $clists is read later in contexts PHPStan can't prove are guarded; default it so it is
// defined even when the (!$alert_summary) collection block below is skipped (empty = no lists).
$clists = array();
$pfb_source_notes = array();
$pfb_source_choices = array('4' => array(), '6' => array(), 'Permit' => array(), 'Deny' => array());	// by IP family, or what a domain is to get, each Custom Source to ask about, with its note

// Collect the Custom Sources of the Permit, Exempt and DNSBL groups, and the Exclusion list
if (!$alert_summary) {

	foreach (array('ipwhitelist4' => 'ipv4', 'ipwhitelist6' => 'ipv6') as $type => $gtype) {
		$clists[$type] = pfb_custom_sources($gtype);
		$pfb_source_notes += pfb_custom_source_notes($gtype, $clists[$type]);

		// Add Default pfBlockerNG IP Whitelist
		if (empty($clists[$type]['options'])) {
			$clists[$type]['options'][] = 'NEW_pfB_Whitelist_' . substr($gtype, 2);
		}
	}

	foreach (array(array('ipexempt4', 'ipv4', 'Exempt', '4'), array('ipexempt6', 'ipv6', 'Exempt', '6'), array('dnsblpermit', 'dnsbl', 'Permit', 'Permit'), array('dnsbl', 'dnsbl', 'Deny', 'Deny')) as [$type, $gtype, $use, $choice]) {
		$clists[$type] = pfb_own_lists($gtype, $use);
		$pfb_source_choices[$choice] = array_replace(array_fill_keys($clists[$type]['options'], ''), pfb_custom_source_notes($gtype, $clists[$type]));
	}
	$clists['dnsblwhitelist'] = array('data' => pfb_whitelisted());
	foreach (pfb_policy_group_takers() as $policy => $name) {
		$clists['dnsblpolicies'][$policy] = pfb_whitelisted((string) $policy);
		$pfb_source_choices['policies'][$policy] = array('name' => $name, 'choices' => (object) pfb_policy_permit_choices((string) $policy));
	}

	$clists['tld_wildcard_exclusion'] = array('data' => array());
	// issue #1782: $idn=TRUE, as its runtime consumer (pfblockerng.inc) decodes it: a Unicode key
	// here would never match a $domain derived from a punycode log field.
	foreach (pfb_text_area_decode(PfbConfig::read('dnsbl/tld_wildcard_exclusion'), TRUE, TRUE, TRUE) as $line) {

		// Create string (Domain and Comment if found)
		if (isset($line[1])) {
			$clists['tld_wildcard_exclusion']['data'][$line[0]] = "{$line[0]} {$line[1]}\r\n";
		} else {
			$line[0] = trim($line[0]);
			$clists['tld_wildcard_exclusion']['data'][$line[0]] = "{$line[0]}\r\n";
		}
	}
}

// Collect all existing unlocked Domains: Core's set is the source of truth (#3977)
$dnsbl_unlock_error = NULL;
$dnsbl_unlock	= pfb_text_english(static function () use (&$dnsbl_unlock_error): array { return pfb_dnsbl_unlocks('pfb_core_call', $dnsbl_unlock_error); });
if ($dnsbl_unlock_error !== NULL) {
	pfb_logger("\npfblockerng_alerts: pfBlockerNG Core did not give the temporary DNSBL unlocks: {$dnsbl_unlock_error}\n", 1);
}

// Collect all existing unlocked IPs, and the tables each is unlocked in: Core holds them (issues #1508, #4716)
$ip_unlock_error = $ip_unlock_queued = $ip_deny_tables = NULL;
$ip_unlocks	= pfb_text_english(static function () use (&$ip_unlock_error, &$ip_unlock_queued, &$ip_deny_tables): array {
	return pfb_ip_unlocks('pfb_core_call', $ip_unlock_error, $ip_unlock_queued, $ip_deny_tables);
});
$ip_unlock	= pfb_ip_unlock_tables($ip_unlocks, $ip_deny_tables);
if ($ip_unlock_error !== NULL) {
	pfb_logger("\npfblockerng_alerts: pfBlockerNG Core did not give the temporary IP unlocks: {$ip_unlock_error}\n", 1);
}
$pfb['filterlogentries'] = FALSE;

if (!$stats_data && isset($_REQUEST)) {

	// Define alerts log filter rollup window variable and collect widget alert pivot details
	if (isset($_REQUEST['filterip']) || isset($_REQUEST['filterdnsbl'])) {

		if (isset($_REQUEST['filterip'])) {
			$filterfieldsarray[0][13]	= pfb_alerts_filter_value($_REQUEST['filterip']);
			$pfbdnscnt			= 0;
		}
		else {
			$filterfieldsarray[1][13]	= pfb_alerts_filter_value($_REQUEST['filterdnsbl']);
			$pfbdenycnt			= $pfbpermitcnt = $pfbmatchcnt = 0;
		}
		$pfb['filterlogentries']		= TRUE;
	}
	else {
		$pfb['filterlogentries']		= FALSE;
	}

	// Re-enable any Alert 'filter settings' on page refresh
	if (isset($_REQUEST['refresh'])) {
		$refresharr = json_decode($_REQUEST['refresh'], TRUE);
		if (isset($refresharr)) {
			foreach ($refresharr as $id => $row) {
				foreach ($row as $key => $type) {
					if (isset($filterfieldsarray[$id][$key])) {
						$filterfieldsarray[$id][$key] = pfb_alerts_filter_value($type);
					}
				}
			}
		}
		$pfb['filterlogentries']	= TRUE;
	}

	if ($pfb['filterlogentries']) {
		$filterfieldsarray		= pfb_alerts_filters($filterfieldsarray);
		$pfb['filterlogentries']	= $filterfieldsarray !== array();
	}
}


// Select field options

$options_pfbpageload	= [	'unified'		=> pfb_text('reports.page.unified'),
				'default'		=> pfb_text('reports.page.alerts'),
				'ip_block_stat'		=> pfb_text('tab.reports.ip_block_stats'),
				'ip_permit_stat'	=> pfb_text('tab.reports.ip_permit_stats'),
				'ip_match_stat'		=> pfb_text('tab.reports.ip_match_stats'),
				'reply'			=> pfb_text('tab.reports.dns_reply'),
				'dnsbl_reply_stat'	=> pfb_text('tab.reports.dns_reply_stats'),
				'dnsbl_stat'		=> pfb_text('tab.reports.dnsbl_block_stats')
				];

$options_pfbmaxtable	= [	'100'	=> '100',
				'1000'	=> '1,000',
				'2000'	=> '2,000',
				'3000'	=> '3,000',
				'4000'	=> '4,000',
				'5000'	=> '5,000',
				'6000'	=> '6,000',
				'7000'	=> '7,000',
				'8000'	=> '8,000',
				'9000'	=> '9,000',
				'10000'	=> '10,000',
				'max'	=> pfb_text('reports.settings.max_rows.no_limit')
				];

$options_pfbextdns	= [	'8.8.4.4'		=> 'Google 8.8.4.4',
				'8.8.8.8'		=> 'Google 8.8.8.8',
				'208.67.220.220'	=> 'OpenDNS 208.67.220.220',
				'208.67.222.222'	=> 'OpenDNS 208.67.222.222',
				'84.200.69.80'		=> 'DNS Watch 84.200.69.80',
				'84.200.70.40'		=> 'DNS Watch 84.200.70.40',
				'37.235.1.174'		=> 'FreeDNS 37.235.1.174',
				'37.235.1.177'		=> 'FreeDNS 37.235.1.177',
				'91.239.100.100'	=> 'UncensoredDNS 91.239.100.100',
				'89.233.43.71'		=> 'UncensoredDNS 89.233.43.71',
				'9.9.9.9'		=> 'Quad9 9.9.9.9',
				'149.112.112.112'	=> 'Quad9 149.112.112.112',
				'1.1.1.1'		=> 'Cloudflare 1.1.1.1',
				'1.0.0.1'		=> 'Cloudflare 1.0.0.1',
				'77.88.8.8'		=> 'Yandex 77.88.8.8',
				'77.88.8.1'		=> 'Yandex 77.88.8.1'
				];

$options_pfbreplytypes	= [	'resolver'	=> 'resolver',
				'reply'		=> 'reply',
				'cache'		=> 'cache',
				'local'		=> 'local',
				'servfail'	=> 'servfail',
				'Unknown'	=> 'Unknown'
				];

$options_pfbreplyrec	= [	'A'		=> 'A',
				'AAAA'		=> 'AAAA',
				'CNAME'		=> 'CNAME',
				'DNSKEY'	=> 'DNSKEY',
				'DS'		=> 'DS',
				'KEY'		=> 'KEY',
				'MX'		=> 'MX',
				'NAPTR' 	=> 'NAPTR',
				'NS'		=> 'NS',
				'NSEC3'		=> 'NSEC3',
				'PTR'		=> 'PTR',
				'SOA'		=> 'SOA',
				'SRV'		=> 'SRV',
				'TXT'		=> 'TXT',
				'TYPE65'	=> 'TYPE65',
				'Unknown'	=> 'Unknown'
				];

$options_pfbchartcnt	= [	'24'	=> pfb_text('reports.range.24'),
				'48'	=> pfb_text('reports.range.48'),
				'72'	=> pfb_text('reports.range.72'),
				'96'	=> pfb_text('reports.range.96'),
				'120'	=> pfb_text('reports.range.120'),
				'144'	=> pfb_text('reports.range.144'),
				'168'	=> pfb_text('reports.range.168'),
				'336'	=> pfb_text('reports.range.336'),
				'672'	=> pfb_text('reports.range.672'),
				'1344'	=> pfb_text('reports.range.1344'),
				'2016'	=> pfb_text('reports.range.2016'),
				'2688'	=> pfb_text('reports.range.2688'),
				'4032'	=> pfb_text('reports.range.4032'),
				'8064'	=> pfb_text('reports.range.8064'),
				'max'	=> pfb_text('reports.range.all')
				];

$options_pfbchartstyle	= [	'twotone'	=> pfb_text('reports.chart.style.twotone'),
				'greyscale'	=> pfb_text('reports.chart.style.greyscale'),
				'multi'		=> pfb_text('reports.chart.style.multi')
				];

$options_ip_stats	= [	'ipchart'	=> pfb_text('reports.panel.ip_timeline'),
				'srcipin'	=> pfb_text('reports.hide.src_ip_in'),
				'srcipout'	=> pfb_text('reports.hide.src_ip_out'),
				'dstipin'	=> pfb_text('reports.hide.dst_ip_in'),
				'dstipout'	=> pfb_text('reports.hide.dst_ip_out'),
				'srcport'	=> pfb_text('reports.hide.src_port'),
				'dstport'	=> pfb_text('reports.panel.dst_port'),
				'geoip'		=> pfb_text('reports.panel.geoip'),
				'asn'		=> pfb_text('reports.panel.asn'),
				'aliasname'	=> pfb_text('reports.panel.aliasname'),
				'feed'		=> pfb_text('reports.panel.feed'),
				'interface'	=> pfb_text('reports.panel.interface'),
				'protocol'	=> pfb_text('reports.panel.protocol'),
				'direction'	=> pfb_text('reports.panel.direction'),
				'date'		=> pfb_text('reports.hide.ip_date')
				];

$options_pfbdnsblstat	= [	'dnsblchart'	=> pfb_text('reports.panel.dnsbl_timeline'),
				'dnsbldomain'	=> pfb_text('reports.panel.blocked_domain'),
				'dnsblevald'	=> pfb_text('reports.hide.blocked_evaluated'),
				'dnsblgptotal'	=> pfb_text('reports.panel.group_count'),
				'dnsblgpblock'	=> pfb_text('reports.panel.blocked_group'),
				'dnsblfeed'	=> pfb_text('reports.panel.feed'),
				'dnsblip'	=> pfb_text('reports.panel.source_ip'),
				'dnsblagent'	=> pfb_text('reports.hide.blocking_mode'),
				'dnsbltld'	=> pfb_text('reports.panel.tld'),
				'dnsblwebtype'	=> pfb_text('reports.hide.webpage_types'),
				'dnsblmode'	=> pfb_text('reports.panel.dnsbl_modes'),
				'dnsbldatehr'	=> pfb_text('reports.panel.date_hour'),
				'dnsbldatehrmin'=> pfb_text('reports.panel.date_hour_minute'),
				'dnsbldate'	=> pfb_text('reports.panel.date')
				];

$options_pfbdnsblreplystat = [	'replychart'    => pfb_text('reports.panel.reply_timeline'),
				'replytype'	=> pfb_text('reports.panel.reply_type'),
				'replyorec'	=> pfb_text('reports.panel.reply_original_record'),
				'replyrec'	=> pfb_text('reports.panel.reply_record'),
				'replyttl'	=> pfb_text('reports.hide.ttl'),
				'replygeoip'	=> pfb_text('reports.panel.reply_geoip'),
				'replydomain'	=> pfb_text('reports.panel.reply_domain'),
				'replytld'	=> pfb_text('reports.panel.reply_tld'),
				'replytld2'	=> pfb_text('reports.panel.reply_tld_2'),
				'replytld3'	=> pfb_text('reports.panel.reply_tld_3'),
				'replysrcip'	=> pfb_text('reports.panel.reply_src_ip'),
				'replydstip'	=> pfb_text('reports.panel.reply_dst_ip'),
				'replysrcipd'	=> pfb_text('reports.panel.reply_src_ip_domain'),
				'replydate'	=> pfb_text('reports.panel.date')
				];

if (isset($_POST) && !empty($_POST)) {

	// Save Alerts tab customizations
	if (isset($_POST['save'])) {

		// Validate Select field options
		$select_options = array(	'pfbpageload'		=> 'unified',
						'pfbmaxtable'		=> '1000',
						'pfbextdns'		=> '8.8.8.8',
						'pfbchartcnt'		=> '24',
						'pfbchartstyle'		=> 'twotone'
						);

		foreach ($select_options as $s_option => $s_default) {
			// issue #3543: a select the native form omits reads as null; default it before array_key_exists()
			$_POST[$s_option] ??= $s_default;
			if (is_array($_POST[$s_option])) {
				$_POST[$s_option] = $s_default;
			}
			elseif (!array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
				$_POST[$s_option] = $s_default;
			}
		}

		// Validate Select field (array) options
		$select_options = array(	'pfbreplytypes'		=> '',
						'pfbreplyrec'		=> '',
						'pfbblockstat'		=> '',
						'pfbpermitstat'		=> '',
						'pfbmatchstat'		=> '',
						'pfbdnsblstat'		=> '',
						'pfbdnsblreplystat'	=> ''
						);

		$select_ip_options = array( 'pfbblockstat', 'pfbpermitstat', 'pfbmatchstat' );

		foreach ($select_options as $s_option => $s_default) {
			$_POST[$s_option] ??= $s_default;

			// Array to validate against
			if (in_array($s_option, $select_ip_options)) {
				$query = $options_ip_stats;
			} else {
				$query = ${"options_$s_option"};
			}

			if (is_array($_POST[$s_option])) {
				foreach ($_POST[$s_option] as $post_option) {
					// issue #4000: a crafted nested list is not an option key (array_key_exists() throws on it)
					if (!is_string($post_option) || !array_key_exists($post_option, $query)) {
						$_POST[$s_option] = $s_default;
						break;
					}
				}
			}
			elseif (!array_key_exists($_POST[$s_option], $query)) {
				$_POST[$s_option] = $s_default;
			}
		}

		// Unified Log - Light/Dark Theme Hex settings
		$uni_hex_fields = array();
		foreach ($uni_defaults as $u_type => $u_cfg) {
			$uni_hex_fields["uni{$u_type}"] = $u_cfg['light_default'];
		}
		foreach ($uni_defaults as $u_type => $u_cfg) {
			$uni_hex_fields["uni{$u_type}2"] = $u_cfg['dark_default'];
		}
		foreach ($uni_hex_fields as $h_type => $h_default) {
			if (isset($_POST[$h_type]) && !empty($_POST[$h_type])) {
				$pfb['aglobal'][$h_type] = pfb_filter($_POST[$h_type], PFB_FILTER_HEX_COLOR, 'alerts hex', $h_default);
			} else {
				$pfb['aglobal'][$h_type] = $h_default;
			}
		}

		$pfb['aglobal']['pfbchart1']		= '#0C6197';
		if (isset($_POST['pfbchart1']) && !empty($_POST['pfbchart1'])) {
			$pfb['aglobal']['pfbchart1'] = pfb_filter($_POST['pfbchart1'], PFB_FILTER_HEX_COLOR, 'alerts hex', '#0C6197');
		}

		$pfb['aglobal']['pfbchart2']		= '#7A7A7A';
		if (isset($_POST['pfbchart2']) && !empty($_POST['pfbchart2'])) {
			$pfb['aglobal']['pfbchart2'] = pfb_filter($_POST['pfbchart2'], PFB_FILTER_HEX_COLOR, 'alerts hex', '#7A7A7A');
		}

		// issue #2123: an unchecked checkbox is absent from $_POST; PFB_FILTER_ON_OFF
		// emits the owner-ruled empty Off token for it, and writeSection() below
		// normalises the value through the key's registered adapter.
		$pfb['aglobal']['alertrefresh']		= pfb_filter($_POST['alertrefresh'] ?? '', PFB_FILTER_ON_OFF, 'alerts alertrefresh');

		$pfb['aglobal']['pfbpageload']		= $_POST['pfbpageload']					?: 'unified';
		$pfb['aglobal']['pfbmaxtable']		= $_POST['pfbmaxtable']					?: '1000';
		$pfb['aglobal']['pfbextdns']		= $_POST['pfbextdns']					?: '8.8.8.8';
		$pfb['aglobal']['pfbreplytypes']	= implode(',', (array)$_POST['pfbreplytypes'])		?: '';
		$pfb['aglobal']['pfbreplyrec']		= implode(',', (array)$_POST['pfbreplyrec'])		?: '';
		$pfb['aglobal']['pfbchartcnt']		= $_POST['pfbchartcnt']					?: '24';
		$pfb['aglobal']['pfbchartstyle']	= $_POST['pfbchartstyle']				?: 'twotone';
		$pfb['aglobal']['pfbblockstat']		= implode(',', (array)$_POST['pfbblockstat'])		?: '';
		$pfb['aglobal']['pfbpermitstat']	= implode(',', (array)$_POST['pfbpermitstat'])		?: '';
		$pfb['aglobal']['pfbmatchstat']		= implode(',', (array)$_POST['pfbmatchstat'])		?: '';
		$pfb['aglobal']['pfbdnsblstat']		= implode(',', (array)$_POST['pfbdnsblstat'])		?: '';
		$pfb['aglobal']['pfbdnsblreplystat']	= implode(',', (array)$_POST['pfbdnsblreplystat'])	?: '';

		// Canonical integers only: the parsed value is stored, never the POST string
		foreach ($aglobal_array as $type => $value) {
			$posted = $_POST[$type] ?? '';
			if (is_string($posted) && ctype_digit($posted) && $posted <= 5000) {
				$pfb['aglobal'][$type] = (string) (int) $posted;
			} else {
				$pfb['aglobal'][$type] = $value;
			}
		}

		// Remove obsolete XML tag
		if (isset($pfb['aglobal']['hostlookup'])) {
			unset($pfb['aglobal']['hostlookup']);
		}

		// The view to come back to
		$pageview = $_POST['pageview'] ?? NULL;
		if (!in_array($pageview, array('dnsbl_stat', 'dnsbl_reply_stat', 'ip_block_stat', 'ip_permit_stat', 'ip_match_stat', 'reply', 'unified', 'alert'), TRUE)) {
			$pageview = 'alert';
		}

		PfbConfig::writeSection('installedpackages/pfblockerngglobal', $pfb['aglobal']);
		$not_saved = pfb_dns_config_write_failed(write_config('pfBlockerNG: Update ALERT tab settings.', FALSE));
		header("Location: /pfblockerng/pfblockerng_alerts.php?view={$pageview}" . ($not_saved ? '&savemsg=' . urlencode(pfb_text('reports.error.not_saved')) : ''));
		exit;
	}

	$filter_type = array();
	foreach ($_POST as $key => $post) {
		if (!in_array($post, array('', NULL, array()), TRUE) && strpos($key, 'filterlogentries_') !== FALSE) {	// 0 is a value
			$f_type = substr(substr($key, strrpos($key, '_') + 1), 0, 2);
			if ($f_type != 'cl' && $f_type != 'su') {
				$filter_type[$f_type] = '';
			}
		}
	}

	// Collect 'Filter selection' from 'Alert Statistics' Filter action and convert to existing filter fields
	if (!isset($_POST['filterlogentries_submit'])) {

		$f_value = key($filter_type);
		if (!empty($f_value)) {
			$ftypes = array();
			switch ($f_value) {
				case 'ip':
					$ftypes = array('ipdate' => 'ipdate', 'ipinterface' => 'ipint', 'ipprotocol' => 'ipproto', 'ipsrcipin' => 'ipsrcip',
							'ipsrcipout' => 'ipsrcip', 'ipdstipin' => 'ipdstip', 'ipdstipout' => 'ipdstip',
							'ipsrcport' => 'ipsrcport', 'ipdstport' => 'ipdstport', 'ipdirection' => '', 'ipgeoip' => 'ipgeoip',
							'ipaliasname' => 'ipalias', 'ipfeed' => 'ipfeed', 'ipasn' => 'ipasn' );
					break;
				case 'dn':
				case 'py':
					$ftypes = array('dnsblwebtype' => 'dnsbltype', 'dnsbldate' => 'dnsbldate', 'dnsbldatehr' => 'dnsbldate',
							'dnsbldatehrmin' => 'dnsbldate', 'dnsbldomain' => 'dnsbldomain', 'dnsbltld' => 'dnsbldomain',
							'dnsblip' => 'dnsblsrcip', 'dnsblagent' => 'dnsblagent', 'dnsblmode' => 'dnsblmode',
							'dnsblevald' => 'dnsbldomain', 'dnsblfeed' => 'dnsblfeed', 'dnsblgpblock' => 'dnsblgroup',
							'dnsblgptotal' => 'dnsblgroup', 'dnsbltype' => 'dnsbltype' );
					break;
				case 're':
					$ftypes = array('replydate' => 'replydate', 'replytype' => 'replytype', 'replyorec' => 'replyorec',
							'replyrec' => 'replyrec', 'replyttl' => 'replyttl', 'replygeoip' => 'replygeoip',
							'replydomain' => 'replydomain', 'replytld' => 'replydomain', 'replytld2' => 'replydomain',
							'replytld3' => 'replydomain', 'replydstip' => 'replydstip', 'replysrcip' => 'replysrcip',
							'replysrcipd' => 'replydomain');
			}

			foreach ($ftypes as $submit_type => $final_type) {
				if (isset($_POST['filterlogentries_submit_' . $submit_type]) && $_POST['filterlogentries_submit_' . $submit_type] !== '') {	// 0 is a value
					$final_type = $ftypes[$submit_type];

					// Split SRC/DST In/Outbound field into two filter fields (IP/GeoIP)
					if ($submit_type == 'replysrcipd') {
						$filter_pair = $_POST['filterlogentries_submit_' . $submit_type];
						$split = strrpos($filter_pair, ',');
						$data = [substr($filter_pair, 0, $split), substr($filter_pair, $split + 1)];
						$_POST['filterlogentries_' . $final_type]	= $data[0];
						$_POST['filterlogentries_replysrcip']		= $data[1] ?? '';
					}
					elseif ($submit_type == 'replydstipd') {
						$data = explode(',', $_POST['filterlogentries_submit_' . $submit_type]);
						$_POST['filterlogentries_' . $final_type]	= $data[0];
						$_POST['filterlogentries_replydstip']		= $data[1] ?? '';
					}
					elseif (strpos($submit_type, 'ipsrcip') !== FALSE || strpos($submit_type, 'ipdstip') !== FALSE) {
						$data = explode(',', $_POST['filterlogentries_submit_' . $submit_type]);
						$_POST['filterlogentries_' . $final_type]	= $data[0];
						$_POST['filterlogentries_ipgeoip']		= $data[1] ?? '';
					}
					else {
						$_POST['filterlogentries_' . $final_type] = $_POST['filterlogentries_submit_' . $submit_type];
					}

					if ($submit_type === 'dnsblagent') {
						unset($_POST['filterlogentries_dnsbltype']);
					}

					// Apply POST setting
					$_POST['filterlogentries_submit'] = '1';
				}
			}
		}
	}

	// Filter Alerts based on user defined 'filter settings'
	// pfSense posts the translated label of the button, so its presence says that it was pressed
	if (isset($_POST['filterlogentries_submit']) && !empty($filter_type)) {

		$f_arr = array();
		foreach ($filter_type as $ftype => $value) {
			switch ($ftype) {
				case 'ip':
					$f_arr = array( 0 => 'iprule',
							2 => 'ipint',
							6 => 'ipproto',
							7 => 'ipsrcip',
							8 => 'ipdstip',
							9 => 'ipsrcport',
							10 => 'ipdstport',
							12 => 'ipgeoip',
							13 => 'ipalias',
							15 => 'ipfeed',
							16 => 'ipdsthostname',
							17 => 'ipsrchostname',
							18 => 'ipasn',
							99 => 'ipdate');
					break;
				case 'dn':
				case 'py':
					$f_arr = array( 2 => 'dnsblint',
							7 => 'dnsblsrcip',
							8 => 'dnsbldomain',
							13 => 'dnsblgroup',
							15 => 'dnsblfeed',
							17 => 'dnsblsrchostname',
							19 => 'dnsbltype',
							20 => 'dnsblmode',
							21 => 'dnsbltransport',
							22 => 'dnsbllistenerip',
							23 => 'dnsbllistenerinterface',
							24 => 'dnsblagent',
							99 => 'dnsbldate');
					break;
				case 're':
					$f_arr = array( 81 => 'replytype',
							82 => 'replyorec',
							83 => 'replyrec',
							84 => 'replyttl',
							85 => 'replydomain',
							86 => 'replysrcip',
							87 => 'replydstip',
							88 => 'replygeoip',
							89 => 'replydate',
							90 => 'replytransport',
							91 => 'replylistenerip',
							92 => 'replylistenerinterface');
					break;
			}

			foreach ($f_arr as $key => $atype) {
				$atype = pfb_alerts_filter_value($_POST['filterlogentries_' . "{$atype}"] ?? '');
				if ($key == 6) {
					$atype = strtolower("{$atype}");
				}

				switch ($ftype) {
					case 'ip':
						$filterfieldsarray[0][$key] = $atype;
						break;
					case 'dn':
					case 'py':
						$filterfieldsarray[1][$key] = $atype;
						break;
					case 're':
						$filterfieldsarray[2][$key] = $atype;
						break;
				}
			}
		}

		// Remove blank entries in Filter Fields Array
		$filterfieldsarray = pfb_alerts_filters($filterfieldsarray);
		$pfb['filterlogentries'] = $filterfieldsarray !== array();
	}

	// Clear Filter Alerts
	if (isset($_POST['filterlogentries_clear']) && !empty($_POST['filterlogentries_clear'])) {
		$pfb['filterlogentries'] = FALSE;
		$filterfieldsarray = array();
	}

	// Add a host to an Exempt Custom Source.
	elseif (isset($_POST['addexempt']) && !empty($_POST['addexempt'])) {
		$ip	= pfb_filter($_POST['ip'], PFB_FILTER_IP, 'alerts addexempt');
		$table	= pfb_filter($_POST['table'], PFB_FILTER_WORD, 'alerts addexempt');

		// If IP is not valid or Table not valid, exit.
		if (empty($ip) || empty($table)) {
			$savemsg = pfb_text('reports.error.exempt_operands');
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
			exit;
		}

		$descr = '';
		if (isset($_POST['descr']) && !empty($_POST['descr'])) {
			$descr = pfb_filter($_POST['descr'], PFB_FILTER_HTML, 'alerts addexempt');
		}
		$exempt_list = is_string($_POST['exempt_list'] ?? NULL) ? $_POST['exempt_list'] : '';
		$result = pfb_alerts_ip_action('addexempt', $ip, $table, $descr, $clists, 'pfb_core_call', 0, $exempt_list);
		header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($result['savemsg']));
		exit;
	}

	// Add Domain to a Custom Source of a DNSBL group
	elseif (isset($_POST['dnsbl_add']) && !empty($_POST['dnsbl_add'])) {

		$domain	= pfb_filter($_POST['domain'], PFB_FILTER_DOMAIN, 'alerts dnsbl_add');
		$option	= is_string($_POST['dnsbl_customlist'] ?? NULL) ? $_POST['dnsbl_customlist'] : '';

		// If Domain field is empty, exit.
		if (empty($domain)) {
			$savemsg = pfb_text('reports.error.dnsbl_add_operands');
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg) . "&view={$alert_view}");
			exit;
		}

		$descr = '';
		if (isset($_POST['descr']) && !empty($_POST['descr'])) {
			$descr = pfb_filter($_POST['descr'], PFB_FILTER_HTML, 'alerts dnsbl_add');
		}
		// Save changes
		// Issue #6119: '.<domain>', '||<domain>^' in a list of Adblock rules, is the domain with all its subdomains. A public suffix is blocked alone.
		$suffix = $_POST['dnsbl_wildcard'] == 'true' && pfb_psl_is_public_suffix($domain) === TRUE;
		$subtree = $_POST['dnsbl_wildcard'] == 'true' && !$suffix;
		$entry = $subtree ? ".{$domain}" : $domain;
		$list = $option === '' ? $clists['dnsbl']['default'] : pfb_custom_source_posted($option)[0];
		$history = array();	// what this changes: one write below stores it all, or nothing
		$refused = array();
		if (array_intersect_key($clists['dnsbl'][$list]['data'] ?? array(), array_flip(array_map('pfb_custom_source_domain', array($entry, ".{$domain}"))))) {
			$added = $list;
			$savemsg = pfb_text('reports.dnsbl_add.exists', ['entry' => $entry, 'group' => $list]);
		} else {
			$added = pfb_own_list_add('dnsbl', 'Deny', $option, empty($descr) ? $entry : "{$entry} # {$descr}", $refused);
			if ($added === '') {
				$savemsg = $refused ? pfb_text('reports.error.not_added', ['entry' => $entry, 'reason' => reset($refused)])
				    : pfb_text('reports.dnsbl_add.no_source', ['entry' => $entry]);
			} else {
				$savemsg = pfb_text('reports.dnsbl_add.added', ['entry' => $entry, 'source' => $added]) . ' ' . pfb_text('reports.message.flush');
				$history[] = "Added [ {$entry} ] to the Custom List [ {$added} ]";
			}
			if ($suffix) {
				$savemsg .= ' ' . pfb_text('reports.dnsbl_add.suffix', ['domain' => $domain]);
			}
		}

		// Issue #37: the newest action wins. What the user allows outranks every block, so the domain leaves the Custom Sources that allow it.
		$allowed = $added === '' ? array() : pfb_whitelist_remove($domain, $_POST['dnsbl_wildcard'] == 'true');
		if ($allowed) {
			$history[] = "Removed [ {$domain} ] from the Custom Lists that allow it";
			$savemsg .= ' ' . pfb_text('reports.whitelist.removed', ['entry' => $domain, 'sources' => implode(', ', $allowed)]);
		}
		$savemsg .= $added === '' ? '' : pfb_whitelist_still($domain);

		// Issue #4706: the Custom Sources are settings; as their page's save does, the next Update applies them.
		if ($history && pfb_dns_config_write_failed(write_config('pfBlockerNG: ' . implode('; ', $history), FALSE))) {
			$savemsg = pfb_text('reports.error.domain_not_saved', ['domain' => $domain]);
		} elseif ($history) {
			pfb_alerts_setting_saved('pfb_core_call');
			$savemsg .= ' ' . pfb_text('reports.message.next_update');
		}

		header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg) . "&view={$alert_view}");
		exit;
	}

	// Add Domain/CNAME(s) to a Custom Source that allows them, or to the TLD Exclusion customlist
	elseif (isset($_POST['addwhitelistdom']) && !empty($_POST['addwhitelistdom'])) {

		$domain	= pfb_alerts_post_domain($_POST['domain'], 'alerts addwhitelistdom');
		// The feed of the row; a Custom Source of regular expressions has the name of the pattern after a # (issue #6162)
		$table	= pfb_filter(is_string($_POST['table'] ?? NULL) ? strstr("{$_POST['table']}#", '#', TRUE) : '', PFB_FILTER_WORD, 'alerts addwhitelistdom');

		// If Domain or Table field is empty, exit.
		if (empty($domain) || empty($table)) {
			$savemsg = pfb_alerts_domain_error('Whitelist', $_POST['domain'] ?? '', (string) $domain, pfb_text('reports.error.whitelist_operands'));
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
			exit;
		}
		// Issue #6111: the Group Policy whose clients get the domain, '' for Baseline; `everyone` is Baseline for a row that a policy blocked
		$row_policy = $_POST['dnsbl_policy'] ?? '';
		$policy = $row_policy === 'everyone' ? '' : $row_policy;
		$policy_name = $policy === '' ? '' : (is_string($policy) ? pfb_policy_group_takers()[$policy] ?? NULL : NULL);
		if ($policy_name === NULL) {
			$savemsg = pfb_text('reports.whitelist.no_policy', ['domain' => $domain]);
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
			exit;
		}
		if ($policy !== '') {
			$clists['dnsblwhitelist'] = array('data' => pfb_whitelisted($policy));
		}
		$dnsbl_changed = FALSE;
		$descr = '';
		if (isset($_POST['descr']) && !empty($_POST['descr'])) {
			$descr = pfb_filter($_POST['descr'], PFB_FILTER_HTML, 'alerts addwhitelistdom');
		}

		$wildcard = FALSE;
		if ($_POST['dnsbl_wildcard'] == 'true') {
			$wildcard = TRUE;
		}

		$dnsbl_exclude = FALSE;
		if ($_POST['dnsbl_exclude'] == 'true' && $policy === '') {	// the TLD Exclusion List is Baseline's
			$dnsbl_exclude = TRUE;
		}

		// Query for CNAME(s)
		$cname_list = array();
		if (!empty(pfb_filter($pfb['extdns'], PFB_FILTER_IP, 'alerts addwhitelistdom'))) {
			$domain_esc	= escapeshellarg($domain);
			$ext_dns 	= escapeshellarg("@{$pfb['extdns']}");
			$drill_esc	= escapeshellarg($pfb['drill'] ?? '/usr/bin/drill');
			$timeout_esc	= escapeshellarg($pfb['timeout'] ?? '/usr/bin/timeout');
			// 30s DNS ceiling matches the established SafeSearch and whoisconvert lookups (#2014/#2015).
			$cname_lookup_timeout = 30;
			$cname_lookup_kill_grace = 5;
			$cname_lookup_prefix = "{$g['tmp_path']}/pfb_alerts_cname_" . getmypid() . '_' . bin2hex(random_bytes(8));
			$cname_lookup_file = "{$cname_lookup_prefix}_result";
			$cname_lookup_raw_file = "{$cname_lookup_prefix}_raw";
			// '--': a domain that starts with '-' is looked up as a name, never read as a drill option.
			$cname_lookup_pipeline = "{$drill_esc} -- {$domain_esc} {$ext_dns} > " . escapeshellarg($cname_lookup_raw_file) .
				" 2>&1 && /usr/bin/awk '/^;; ANSWER SECTION:/ {a = 1; next} /^;;/ || /^\$/ {a = 0} a && \$4 == \"CNAME\" {print \$1, \$5}' " .
				escapeshellarg($cname_lookup_raw_file);
			$cname_lookup_cmd = "{$timeout_esc} -s TERM -k {$cname_lookup_kill_grace} {$cname_lookup_timeout} /bin/sh -c " .
				escapeshellarg($cname_lookup_pipeline) . ' > ' . escapeshellarg($cname_lookup_file) . " 2>&1 < /dev/null";
			$cname_lookup_output = array();
			$cname_lookup_status = 0;
			exec($cname_lookup_cmd, $cname_lookup_output, $cname_lookup_status);
			if ($cname_lookup_status === 124) {
				pfb_logger("\npfblockerng_alerts: CNAME lookup TIMED OUT (killed); discarding partial output\n", 2);
			} elseif ($cname_lookup_status !== 0) {
				pfb_logger("\npfblockerng_alerts: CNAME lookup FAILED (exit {$cname_lookup_status}); discarding output\n", 2);
			} elseif (!is_file($cname_lookup_file)) {
				pfb_logger("\npfblockerng_alerts: CNAME lookup FAILED (capture missing); discarding output\n", 2);
			} else {
				// The associated CNAMEs are the answer's chain from the looked-up name, not every CNAME record.
				$cname_list = pfb_alerts_cname_chain(file($cname_lookup_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: array(), $domain);
			}
			@unlink($cname_lookup_file);
			@unlink($cname_lookup_raw_file);
		}

		// Remove 'www.' prefix; no whitelist or TLD Exclusion entry may be for a whole public suffix
		$posted_domain = $domain;
		$domain = pfb_alerts_whitelist_name(strtolower($domain));	// lower case, as the stored whitelist keys are
		$refusal = $dnsbl_exclude ? pfb_alerts_exclude_refusal($posted_domain, $domain) : ($wildcard ? pfb_alerts_wildcard_refusal($posted_domain, $domain) : '');
		if (!$dnsbl_exclude && !$wildcard) {
			$refusal = pfb_alerts_exact_refusal($posted_domain, $domain);
		}
		if ($refusal !== '') {
			$savemsg = $refusal;
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
			exit;
		}

		// Whitelist Domain/CNAME(s)
		$history = array();	// what this changes: one write below stores it all, or nothing
		if (!$dnsbl_exclude) {

			// Each entry is compared with the stored whitelist on its own: the named domain and each CNAME target is
			// written when it is missing, so a whitelisted domain whose CNAME changed still gets its new targets.
			// $wl_seen holds the named domain's entries, so a target that repeats one (as with www.x.com CNAME x.com)
			// is not written or named twice. Targets cannot repeat each other: the chain stops at a name met again.
			$whitelist	= '';
			$wl_added	= array();
			$wl_listed	= array();
			$wl_refused	= array();
			$wl_unchecked	= array();
			$wl_unusable	= array();
			$wl_seen	= $wildcard ? array(".{$domain}" => TRUE) : array($domain => TRUE, "www.{$domain}" => TRUE);

			if (pfb_alerts_whitelist_needs_write($clists['dnsblwhitelist']['data'], $domain, $wildcard)) {
				$comment = !empty($descr) ? " # {$descr}" : '';
				if ($wildcard) {
					$whitelist = ".{$domain}{$comment}";
				} else {
					$whitelist = "{$domain}{$comment}\r\nwww.{$domain}{$comment}";
				}
				$wl_added[] = $wildcard ? ".{$domain}" : $domain;
			} else {
				$wl_listed[] = $wildcard ? ".{$domain}" : $domain;
			}

			foreach ($cname_list as $cname) {

				// drill prints the target with its bytes escaped: read it back as the name it is (a Unicode name in
				// punycode). One that is not a usable name is never written; the page names it, escaped.
				$target = pfb_alerts_cname_target($cname);
				if ($target['name'] === NULL) {
					pfb_logger("\npfblockerng_alerts: CNAME [ {$target['shown']} ] for [ {$domain} ] not whitelisted: it is not a usable name\n", 2);
					$wl_unusable[] = $target['shown'];
					continue;
				}

				// Stored whitelist keys are lower case, so a target is compared, checked, named and written in lower case.
				$cname = strtolower($target['name']);

				// An invalid CNAME is never written. One that is still name text (a single label, or a name with no
				// punycode form) takes the suffix check below, so the page names it as refused or not checked; any
				// other is named as not a usable name.
				$valid = !empty(pfb_filter($cname, PFB_FILTER_DOMAIN, 'alerts addwhitelistdom'));
				if ($valid && (isset($wl_seen[$cname]) || isset($wl_seen[".{$cname}"]))) {
					continue;
				}

				// A target is written as the single name it is: an entry for a whole public suffix does nothing useful,
				// and one that cannot be checked is not written either: refuse it and say so. A suffix below the target
				// does not count. With no entry for it, the next Update keeps its temporary unlock.
				$covers = pfb_alerts_exact_is_suffix($cname);
				if ($covers !== FALSE) {
					$why = $covers === NULL ? 'the Public Suffix List cannot be read' : 'it is a whole public suffix';
					pfb_logger("\npfblockerng_alerts: CNAME [ {$cname} ] for [ {$domain} ] not whitelisted: {$why}\n", 2);
					if ($covers === NULL) {
						$wl_unchecked[] = $cname;
					} else {
						$wl_refused[] = $cname;
					}
					continue;
				}
				if (!$valid) {
					pfb_logger("\npfblockerng_alerts: CNAME [ {$target['shown']} ] for [ {$domain} ] not whitelisted: it is not a usable name\n", 2);
					$wl_unusable[] = $target['shown'];
					continue;
				}

				// The wildcard option covers the named domain only: a CNAME target is the single name it is.
				if (pfb_alerts_whitelist_needs_write($clists['dnsblwhitelist']['data'], $cname, FALSE)) {
					$whitelist .= ($whitelist !== '' ? "\r\n" : '') . "{$cname} # CNAME for ({$domain})";
					$wl_added[] = $cname;
				} else {
					$wl_listed[] = $cname;
				}
			}

			// Save changes. Exact apex already listed must not skip a
			// leading-dot wildcard write — TLD/zone children stay blocked
			// until ".{$domain}" exists.
			$option	= is_string($_POST['dnsbl_permitlist'] ?? NULL) ? $_POST['dnsbl_permitlist'] : '';
			$allowed	= '';
			$wl_untaken	= array();	// CNAME targets that the Custom Source does not take
			if ($whitelist !== '') {
				$allowed = $policy === '' ? pfb_own_list_add('dnsbl', 'Permit', $option, $whitelist, $wl_untaken) : pfb_policy_permit_add($policy, $option, $whitelist, $wl_untaken);
				if ($allowed === '') {
					$savemsg = $wl_untaken ? pfb_text('reports.error.not_added', ['entry' => $domain, 'reason' => reset($wl_untaken)])
					    : pfb_text('reports.whitelist.no_source', ['domain' => $domain]);
					header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
					exit;
				}
				$wl_added = array_diff($wl_added, array_keys($wl_untaken));
			}

			$said = array();
			if (!empty($wl_added)) {
				$said[] = pfb_text('reports.whitelist.added', ['names' => implode(' | ', $wl_added)]);
			}
			if (!empty($wl_listed)) {
				$said[] = pfb_text('reports.whitelist.listed', ['names' => implode(' | ', $wl_listed)]);
			}
			if (!empty($wl_refused)) {
				$said[] = pfb_text('reports.whitelist.suffix', ['names' => implode(' | ', $wl_refused)]);
			}
			if (!empty($wl_unchecked)) {
				$said[] = pfb_text('reports.whitelist.unchecked', ['names' => implode(' | ', $wl_unchecked)]);
			}
			if (!empty($wl_unusable)) {
				$said[] = pfb_text('reports.whitelist.unusable', ['names' => implode(' | ', $wl_unusable)]);
			}
			if (!empty($wl_untaken)) {
				$said[] = pfb_text('reports.whitelist.untaken', [
				    'names' => implode(' | ', array_keys($wl_untaken)), 'reason' => reset($wl_untaken), 'domain' => $domain]);
			}
			if (!empty($wl_added)) {
				$said[] = pfb_text('reports.message.flush');
				$said[] = pfb_text('reports.whitelist.source', ['source' => $allowed]);
				if ($policy !== '') {
					$said[] = trim(pfb_text('reports.whitelist.for_policy', ['policy' => $policy_name]) . ' ' . (str_ends_with($option, ':+') ? '' : pfb_policy_permit_choices($policy)[$option] ?? ''));
				}
				$history[] = 'Added [ ' . implode(' | ', $wl_added) . " ] to the Custom List [ {$allowed} ]";
			}

			// Issue #37: reconcile the two user stores. Whitelisting a domain is the
			// user's "stop blocking this" intent, so also strip it (its www. and, when
			// wildcarded, the entries with all subdomains) from every Custom Source that Baseline
			// blocks with -- the stores then agree at rest, not merely via query-time band
			// precedence (what the user allows outranks a block). A group that Baseline leaves out keeps its own, and
			// on a row that a Group Policy blocked nothing leaves a list (issue #6111): another policy can use it too.
			$variants = $wildcard ? array($domain, "www.{$domain}", ".{$domain}", '.' . strtolower($posted_domain)) : array($domain, "www.{$domain}");
			$cl_changed = array();
			foreach ($row_policy === '' ? array_keys(pfb_whitelist_groups()) : array() as $row) {
				$cl_changed = array_merge($cl_changed, pfb_custom_source_remove('dnsbl', $row, $variants));
			}
			if (!empty($cl_changed)) {
				$history[] = "Removed [ {$domain} ] from Custom List [ " . implode(' ], [ ', $cl_changed) . ' ] (whitelisted)';
				$said[] = pfb_text('reports.whitelist.also_removed', ['sources' => implode(', ', $cl_changed)]);
			}
			$savemsg = implode(' ', $said);
		}

		// Save Domain/CNAME(s) to the TLD Exclusion customlist
		else {
			$excluded	= array($domain);
			$exclude_lines	= array(!empty($descr) ? "{$domain} # {$descr}" : "{$domain}");
			$ex_refused	= array();
			$ex_unchecked	= array();
			$ex_unusable	= array();

			foreach ($cname_list as $cname) {

				// drill prints the target with its bytes escaped: read it back as the name it is (a Unicode name in
				// punycode). One that is not a usable name is never written; the page names it, escaped.
				$target = pfb_alerts_cname_target($cname);
				if ($target['name'] === NULL) {
					pfb_logger("\npfblockerng_alerts: CNAME [ {$target['shown']} ] for [ {$domain} ] not excluded: it is not a usable name\n", 2);
					$ex_unusable[] = $target['shown'];
					continue;
				}
				$cname = $target['name'];

				// An invalid CNAME is never written. One that is still name text (a single label, or a name with no
				// punycode form) takes the suffix check below, so the page names it as refused or not checked; any
				// other is named as not a usable name.
				$valid = !empty(pfb_filter($cname, PFB_FILTER_DOMAIN, 'alerts addwhitelistdom'));

				// An exclusion entry for a public suffix turns TLD-wildcard blocking off for every name under it: a target
				// that is itself a whole public suffix, or one that cannot be checked, is not written; say so.
				$covers = pfb_alerts_exact_is_suffix($cname);
				if ($covers !== FALSE) {
					$why = $covers === NULL ? 'the Public Suffix List cannot be read' : 'it is a whole public suffix';
					pfb_logger("\npfblockerng_alerts: CNAME [ {$cname} ] for [ {$domain} ] not excluded: {$why}\n", 2);
					if ($covers === NULL) {
						$ex_unchecked[] = $cname;
					} else {
						$ex_refused[] = $cname;
					}
					continue;
				}
				if (!$valid) {
					pfb_logger("\npfblockerng_alerts: CNAME [ {$target['shown']} ] for [ {$domain} ] not excluded: it is not a usable name\n", 2);
					$ex_unusable[] = $target['shown'];
					continue;
				}

				$excluded[]	= $cname;
				$exclude_lines[] = "{$cname} # CNAME for ({$domain})";
			}
			$exclude_string = implode("\r\n", $exclude_lines);

			if (count($exclude_lines) > 1) {
				$savemsg = pfb_text('reports.exclusion.added.names', ['names' => implode(' | ', $excluded)]);
			}
			else {
				$savemsg = pfb_text('reports.exclusion.added', ['domain' => $domain]);
			}
			if (!empty($ex_refused)) {
				$savemsg .= ' ' . pfb_text('reports.exclusion.suffix', ['names' => implode(' | ', $ex_refused)]);
			}
			if (!empty($ex_unchecked)) {
				$savemsg .= ' ' . pfb_text('reports.exclusion.unchecked', ['names' => implode(' | ', $ex_unchecked)]);
			}
			if (!empty($ex_unusable)) {
				$savemsg .= ' ' . pfb_text('reports.exclusion.unusable', ['names' => implode(' | ', $ex_unusable)]);
			}

			if (!isset($clists['tld_wildcard_exclusion']['data'][$domain])) {
				$data = '';
				foreach ($clists['tld_wildcard_exclusion']['data'] as $line) {
					$data .= "{$line}";
				}
				$data .= "{$exclude_string}\r\n";
				$clists['tld_wildcard_exclusion']['base64'] = pfb_text_area_encode($data);
				PfbConfig::write('dnsbl/tld_wildcard_exclusion', $clists['tld_wildcard_exclusion']['base64']);
				$history[] = "Added [ {$domain} ] to DNSBL TLD Exclusion list.";
			}
		}
		if ($history) {
			$dnsbl_changed = !pfb_dns_config_write_failed(write_config('pfBlockerNG: ' . implode('; ', $history), FALSE));
			if (!$dnsbl_changed) {
				$savemsg = pfb_text('reports.error.domain_not_saved', ['domain' => $domain]);
			}
		}

		// Issue #4706: the whitelist and the TLD Exclusion are settings; as their pages' saves do, the next Update applies
		// them. That Update's build ends the temporary unlock of a domain the whitelist now covers (issue #1508), unless a
		// temporary lock above the domain keeps the unlock in force.
		if ($dnsbl_changed) {
			pfb_alerts_setting_saved('pfb_core_call');
			$savemsg .= ' ' . pfb_text('reports.message.next_update');
		}
		header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
		exit;
	}

	// Delete entry from the TLD Exclusion customlist and from Custom Sources (Exempt and Permit)
	elseif (isset($_POST['entry_delete']) && !empty($_POST['entry_delete'])) {

		$table = '';
		// issue #1497: every case that reaches the $pfb_found gate below sets $type
		// unconditionally before any read of it; this file-scope name used to be
		// masked by the top-of-file ${"$type"} counter loop's leftover PHP
		// foreach-variable-persists value, which the #1497 explicit-assignment
		// rewrite removed. Same hand-crafted-only class as $table above.
		$type = '';

		$domain = $_POST['domain'] ?? '';
		$exact_permit = $_POST['entry_delete'] === 'delete_domain';
		if ($entry = pfb_filter($domain, PFB_FILTER_IP, 'alerts entry_delete', '', !$exact_permit)) {
			if (!$exact_permit) {
				$table = pfb_filter($_POST['table'] ?? '', PFB_FILTER_WORD, 'alerts entry_delete', '', TRUE);
				if (empty($entry) || empty($table)) {
					$savemsg = pfb_text('reports.error.delete_table', ['ip' => $entry]);
					header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
					exit;
				}
			}
		}

		else {
			// The domain filter accepts a single DNS label in its dotted form.
			$single_label = $exact_permit && is_string($domain) && $domain !== '' && !str_contains($domain, '.');
			$entry = pfb_filter($single_label ? '.' . $domain : $domain, PFB_FILTER_DOMAIN, 'alerts entry_delete');
			if ($single_label) {
				$entry = substr($entry, 1);
			}
			if ($entry === '') {
				$savemsg = pfb_text('reports.error.delete_value');
				header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
				exit;
			}
		}

		$pfb_found = TRUE;
		$dnsbl_py_changes = FALSE;
		$config_flushed = FALSE;

		switch ($_POST['entry_delete']) {
			case 'delete_domain':
			case 'delete_domainwildcard':
				$type	= 'DNSBL Whitelist';
				$policy	= is_string($_POST['dnsbl_policy'] ?? NULL) ? $_POST['dnsbl_policy'] : '';
				$changed = pfb_whitelist_remove($entry, $_POST['entry_delete'] == 'delete_domainwildcard', $policy);
				$pfb_found = $dnsbl_py_changes = $changed !== array();
				$savemsg = $pfb_found ? pfb_text('reports.whitelist.removed', ['entry' => $entry, 'sources' => implode(', ', $changed)]) . pfb_whitelist_still($entry, $policy)
					: pfb_text('reports.whitelist.not_found', ['entry' => $entry]);
				break;
			case 'delete_exclusion':
				$type = 'TLD Exclusion list';
				$savemsg = pfb_text('reports.exclusion.deleted', ['domain' => $entry]);
				if (isset($clists['tld_wildcard_exclusion']['data'][$entry])) {
					unset($clists['tld_wildcard_exclusion']['data'][$entry]);
					$dnsbl_py_changes = TRUE;
				}
				$data = '';
				foreach ($clists['tld_wildcard_exclusion']['data'] as $line) {
					$data .= "{$line}";
				}
				$clists['tld_wildcard_exclusion']['base64'] = pfb_text_area_encode($data);
				PfbConfig::write('dnsbl/tld_wildcard_exclusion', $clists['tld_wildcard_exclusion']['base64']);
				break;
			case 'delete_ip':
				// Issues #4706, #4092: the entry leaves its Custom Sources, and the next Update works out what is blocked
				// again; the page changes no table itself.
				$vtype	= strpos($entry, ':') !== FALSE ? 6 : 4;
				$type	= "IPv{$vtype} Exempt groups";
				$lists	= $clists['ipexempt' . $vtype];
				$match	= pfb_exempt_entry(trim($entry, "'"), $lists);
				$changed = array();
				foreach ($match === NULL ? array() : array_column($lists, 'group') as $group) {
					$changed = array_merge($changed, pfb_custom_source_remove("ipv{$vtype}", $group, array($match[0])));
				}
				if ($changed !== array()) {
					if (pfb_dns_config_write_failed(write_config("pfBlockerNG: Deleted [ {$match[0]} ] from the {$type}", FALSE))) {
						$pfb_found = FALSE;	// not stored: no second write below, nothing pending
						$savemsg = pfb_text('reports.exempt.not_removed', ['entry' => $match[1], 'version' => (string) $vtype]) . ' ' . pfb_text('reports.error.not_saved');
						break;
					}
					$config_flushed = TRUE;
					pfb_alerts_setting_saved('pfb_core_call');
					$savemsg = pfb_text('reports.exempt.removed', ['entry' => $match[1], 'version' => (string) $vtype, 'sources' => implode(', ', $changed)])
					    . ' ' . pfb_text('reports.message.next_update');
				}
				else {
					$pfb_found = FALSE;
					$savemsg = pfb_text('reports.exempt.not_found', ['ip' => $entry, 'version' => (string) $vtype]);
				}
				break;
			case 'delete_ipwhitelist':
				$vtype = 6;
				if (strpos($table, '_v4')) {
					$vtype = 4;
				}

				$table_2 = trim($table, "'");
				$type	= "IPv{$vtype} Permit {$table_2}";
				$ix	= ip_explode(trim($entry, "'"));	// Explode IP into evaluation strings

				$group	= $clists['ipwhitelist' . $vtype][$table_2]['group'] ?? NULL;
				$changed = $group === NULL ? array() : pfb_custom_source_remove("ipv{$vtype}", $group, array($ix[0]));
				if ($changed !== array()) {
					if (pfb_dns_config_write_failed(write_config("pfBlockerNG: Deleted [ {$entry} ] from {$type}", FALSE))) {
						$pfb_found = FALSE;	// not stored: no second write below, nothing pending
						$savemsg = pfb_text('reports.permit.not_removed', ['ip' => $entry, 'alias' => $table]) . ' ' . pfb_text('reports.error.not_saved');
						break;
					}
					$config_flushed = TRUE;
					pfb_alerts_setting_saved('pfb_core_call');
					$savemsg = pfb_text('reports.permit.removed', ['ip' => $entry, 'alias' => $table, 'sources' => implode(', ', $changed)])
					    . ' ' . pfb_text('reports.message.next_update');
				}
				else {
					$pfb_found = FALSE;
					$savemsg = pfb_text('reports.permit.not_found', ['ip' => $entry, 'version' => (string) $vtype, 'alias' => $table_2]);
				}
				break;
			default:
				$pfb_found = FALSE;
				$savemsg = pfb_text('reports.error.delete_action');
				break;
		}

		if ($pfb_found && !$config_flushed) {
			if (pfb_dns_config_write_failed(write_config("pfBlockerNG: Deleted [ {$entry} ] from the {$type}", FALSE))) {
				$savemsg = ($type === 'TLD Exclusion list' ? pfb_text('reports.exclusion.not_deleted', ['entry' => $entry])
				    : pfb_text('reports.whitelist.not_deleted', ['entry' => $entry])) . ' ' . pfb_text('reports.error.not_saved');
			} elseif ($dnsbl_py_changes) {
				// Issue #4706: a DNSBL settings change, applied by the next Update as its page's save would be
				pfb_alerts_setting_saved('pfb_core_call');
				$savemsg .= ' ' . pfb_text('reports.message.next_update');
			}
		}
		header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
		exit;
	}

	// Unlock/Lock DNSBL events
	elseif (isset($_POST['dnsbl_remove']) && !empty($_POST['dnsbl_remove'])) {

		$dnsbl_type	= pfb_filter($_POST['dnsbl_type'], PFB_FILTER_WORD, 'alerts dnsbl_remove');

		$action		= pfb_filter($_POST['dnsbl_remove'], PFB_FILTER_WORD, 'alerts dnsbl_remove');

		// #3977: Lock/Unlock changes the set of temporary unlocks Core holds; pfB-DNS takes it on its next poll.
		// Dispatch: pfb_dnsbl_unlock_action() (unit-tested); unknown action = no-op.
		$ua = pfb_dnsbl_unlock_action($action);
		$domain		= pfb_alerts_unlock_post_domain($_POST['domain'], $ua['mode'], 'alerts dnsbl_remove');

		// If Domain or DNSBL type field is empty, exit.
		if (empty($domain) || empty($dnsbl_type)) {
			$savemsg = pfb_alerts_domain_error('Lock/Unlock', $_POST['domain'] ?? '', (string) $domain, pfb_text('reports.error.lock_domain_operands'));
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
			exit;
		}

		if ($ua['mode'] !== '') {
			// #3977: Core holds the set; pfB-DNS takes it on its next poll, and clears its own decision cache then.
			$unlock_duration = pfb_unlock_duration($_POST['unlock_duration'] ?? NULL);
			$unlock_error = pfb_dnsbl_unlock_toggle('pfb_core_call', $ua['mode'], $domain, $dnsbl_type, time() + $unlock_duration);
		}

		$savemsg = $ua['msg']($domain);	// '' for an unknown action
		if ($ua['mode'] === 'unlock' || $ua['mode'] === 'relock') {
			$savemsg .= ' ' . pfb_text('reports.unlock.ends', ['duration' => pfb_unlock_durations()[$unlock_duration]]);
		}
		if ($ua['mode'] !== '') {
			$savemsg = $unlock_error === NULL ? $savemsg . ' ' . pfb_text('reports.unlock.takes_effect')
			    : pfb_text('reports.unlock.not_changed', ['domain' => $domain, 'reason' => $unlock_error]);
		}
		header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
		exit;
	}

	// Unlock/Lock IP events -- ADR-53 parity (#1412): the icon now posts the
	// EXACT alerted host (never a feed CIDR), same shape the Exempt "+"
	// already posts, so a single PFB_FILTER_IP call replaces the old v4-only,
	// /24-/32-only split-capture regex; any CIDR-shaped or otherwise invalid
	// $_POST['ip'] (either family) is rejected by is_ipaddr() outright.
	elseif (isset($_POST['ip_remove']) && !empty($_POST['ip_remove'])) {

		$ip	= pfb_filter($_POST['ip'], PFB_FILTER_IP, 'alerts ip_remove');
		$table	= pfb_filter($_POST['table'], PFB_FILTER_WORD, 'alerts ip_remove');

		// If IP or table field is empty, exit.
		if (empty($ip) || empty($table)) {
			$savemsg = pfb_text('reports.error.lock_ip_operands');
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
			exit;
		}

		$ip_remove_action = NULL;
		if (is_string($_POST['ip_remove']) &&
		    ($_POST['ip_remove'] === 'unlock' || $_POST['ip_remove'] === 'lock')) {
			$ip_remove_action = $_POST['ip_remove'];
		}
		$unlock_duration = pfb_unlock_duration($_POST['unlock_duration'] ?? NULL);
		$result = pfb_alerts_ip_action($ip_remove_action, $ip, $table, '', $clists, 'pfb_core_call', time() + $unlock_duration);
		if ($result['redirect']) {
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($result['savemsg']));
			exit;
		}
	}

	// Whitelist IP events
	elseif (isset($_POST['ip_white']) && $_POST['ip_white'] == 'true') {

		$ip	= pfb_filter($_POST['ip'], PFB_FILTER_IP, 'alerts ip_white');
		[$table, $source] = pfb_custom_source_posted($_POST['table'] ?? NULL);

		$vtype = '6';
		if (strpos($table, '_v4') !== FALSE) {
			$vtype = '4';
		}

		// If IP or table field is empty, exit.
		if (empty($ip) || empty($table)) {
			$savemsg = pfb_text('reports.error.whitelist_ip_operands');
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($savemsg));
			exit;
		}

		$descr = '';
		if (isset($_POST['descr']) && !empty($_POST['descr'])) {
			$descr = pfb_filter($_POST['descr'], PFB_FILTER_HTML, 'alerts ip_white');
		}

		// Create new IP Whitelist Alias
		if (str_starts_with($table, 'NEW_')) {
			$table = substr($table, 4);
			header("Location: /pfblockerng/pfblockerng_category_edit.php?type=ipv{$vtype}&act=addgroup&atype=" . urlencode("Whitelist|{$ip}|{$descr}"));
			exit;
		}

		$result = pfb_alerts_ip_action('ip_white', $ip, $table, $descr, $clists, 'pfb_core_call', 0, $source);
		if ($result['redirect']) {
			header("Location: /pfblockerng/pfblockerng_alerts.php?savemsg=" . urlencode($result['savemsg']));
			exit;
		}
	}
}


// Array of Log Types for Alerts Filter
if ($pfb['filterlogentries']) {
	$filter_unified = array('Block', 'Permit', 'Match', 'DNSBL', 'DNSBL-python', 'DNS-reply');

	// IP/DNSBL/DNS Reply filter events
	if (isset($filterfieldsarray[0]) && isset($filterfieldsarray[1]) && isset($filterfieldsarray[2])) {

		// Filter for all Unified Log types
		$alert_view	= 'unified';
		$active		= array('unified' => TRUE);
	}

	// IP/DNSBL filter events
	elseif (isset($filterfieldsarray[0]) && isset($filterfieldsarray[1])) {
		if ($alert_view == 'reply') {
			$pfbdnscnt = 0;
		} else {
			$pfbdnsreplycnt = 0;
		}
		unset($filter_unified[5]);

		$alert_view	= 'alert';
		$active		= array('alerts' => TRUE);
	}

	// IP/DNS Reply filter events
	elseif (isset($filterfieldsarray[0]) && isset($filterfieldsarray[2])) {
		$pfbdnscnt = 0;
		unset($filter_unified[3], $filter_unified[4]);

		$alert_view	= 'unified';
		$alert_filters	= 'unified';
		$active		= array('unified' => TRUE);
	}

	// DNSBL/DNS Reply filter events
	elseif (isset($filterfieldsarray[1]) && isset($filterfieldsarray[2])) {
		$pfbdenycnt = $pfbpermitcnt = $pfbmatchcnt = 0;
		unset($filter_unified[0], $filter_unified[1], $filter_unified[2]);

		$alert_view	= 'unified';
		$alert_filters	= 'unified';
		$active		= array('unified' => TRUE);
	}

	// IP filter events
	elseif (isset($filterfieldsarray[0])) {
		$pfbdnscnt = $pfbdnsreplycnt = 0;
		unset($filter_unified[3], $filter_unified[4], $filter_unified[5]);

		$alert_view	= 'alert';
		$active		= array('alerts' => TRUE);
	}

	// DNSBL filter events
	elseif (isset($filterfieldsarray[1])) {
		$pfbdenycnt = $pfbpermitcnt = $pfbmatchcnt = 0;
		if ($alert_view == 'reply') {
			$pfbdnscnt = 0;
		} else {
			$pfbdnsreplycnt = 0;
		}
		unset($filter_unified[0], $filter_unified[1], $filter_unified[2], $filter_unified[5]);

		$alert_view	= 'alert';
		$active		= array('alerts' => TRUE);
	}

	// DNS Reply filter events
	elseif (isset($filterfieldsarray[2])) {
		$pfbdenycnt = $pfbpermitcnt = $pfbmatchcnt = $pfbdnscnt = 0;
		unset($filter_unified[0], $filter_unified[1], $filter_unified[2], $filter_unified[3], $filter_unified[4]);

		$alert_view	= 'reply';
		$alert_filters	= 'reply';
		$active		= array('reply' => TRUE);
	}

	if (!empty($filter_unified)) {
		$filter_unified = array_flip($filter_unified);
	}

	// Add Unbound Mode - DNSBL Modes to Unified Filter
	if (isset($filter_unified['DNSBL'])) {
		$filter_unified['DNSBL-1x1'] = '';
		$filter_unified['DNSBL-Full'] = '';
		$filter_unified['DNSBL-HTTPS'] = '';
	}
}

// Define common variables and arrays for report tables
$continents	= array_flip($pfb['continents']);

// Collect Interfaces
$dnsbl_int = array();
// foreign section: interfaces is a pfSense core section, not in registry
foreach (config_get_path('interfaces', []) as $int) {
	if ($int['ipaddr'] != 'dhcp' && !empty($int['ipaddr']) && !empty($int['subnet'])) {
		$dnsbl_int[] = array("{$int['ipaddr']}/{$int['subnet']}", "{$int['descr']}");
	}
}

// Collect DHCP hostnames/IPs
$local_hosts = pfb_collect_localhosts();

// #3773: one range for every Stats panel (and the JSON endpoint): ?range= if it is an option, else the saved default.
// $stats_now is the one clock read the window start and the "Showing ... to ..." end are both taken from.
$stats_now	= time();
$stats_range	= pfb_stats_range(is_string($_GET['range'] ?? NULL) ? $_GET['range'] : NULL, (string) $pfbchartcnt, $options_pfbchartcnt);
$stats_since	= pfb_stats_since($stats_range, $stats_now);

// Collect Alert Statistics
$stats_timeline = [];
$log_error = NULL;	// why Core did not serve a log the page shows (#4725)
$stat_hidden = array();
if ($stats_data && session_status() === PHP_SESSION_ACTIVE) {
	session_write_close();
}
if ($alert_summary) {

	if ($alert_view == 'dnsbl_stat') {
		$stat_info = array(	'dnsblwebtype'  => 1,
					'dnsbldate'	=> 2,
					'dnsblchart'	=> 2,
					'dnsbldatehr'	=> 2,
					'dnsbldatehrmin'=> 2,
					'dnsbldomain'	=> 3,
					'dnsbltld'	=> 3,
					'dnsblip'	=> 4,
					'dnsblagent'	=> 5,
					'dnsblmode'	=> 6,
					'dnsblevald'	=> 8,
					'dnsblfeed'	=> 9);
	}
	elseif ($alert_view == 'dnsbl_reply_stat') {
		$stat_info = array(	'replydate'	=> 2,
					'replychart'	=> 2,
					'replytype'	=> 3,
					'replyorec'	=> 4,
					'replyrec'	=> 5,
					'replyttl'	=> 6,
					'replydomain'	=> 7,
					'replytld'	=> 7,
					'replytld2'	=> 7,
					'replytld3'	=> 7,
					'replysrcipd'	=> 7,
					'replysrcip'	=> 8,
					'replydstip'	=> 9,
					'replygeoip'	=> 10);
	}
	else {
		$stat_info = array(	'ipdate'	=> 1,
					'ipchart'	=> 1,
					'ipinterface'	=> 4,
					'ipprotocol'	=> 8,
					'ipsrcipin'	=> 9,
					'ipsrcipout'	=> 9,
					'ipdstipin'	=> 10,
					'ipdstipout'	=> 10,
					'ipsrcport'	=> 11,
					'ipdstport'	=> 12,
					'ipdirection'	=> 13,
					'ipgeoip'	=> 14,
					'ipaliasname'	=> 15,
					'ipfeed'	=> 17,
					'ipasn'		=> 20);
	}

	// issue #1814 follow-up: BSD cut/sort/uniq (the pfSense/FreeBSD guest's
	// userland) ABORT with "Illegal byte sequence" on an invalid-UTF-8 byte
	// when the process locale is UTF-8 (pfSense's default) -- silently losing
	// EVERY row in the whole stat/chart panel, not just the one bad row.
	// LC_ALL=C forces byte-safe processing; the `export` form (not a leading
	// `VAR=x cmd`, which only binds the first pipeline member) is required so
	// every stage of the exec() pipeline sees it.
	$lc_bytes	= 'LC_ALL=C; export LC_ALL; ';
	$su_cmd		= "sort | uniq -c";
	$grep_cmd	= "{$pfb['grep']} -v";
	$sss_cmd	= "sort | uniq -c | {$pfb['sed']} 's/^ *//' | sort -nr";

	// dnsbl.log/ip logs' date field is now ISO ('Y-m-d H:i:s', one space token
	// before the hour), so the label is date+"("+hour+")" -- one fewer field
	// than the old 3-token 'M j H:i:s' shape this pipeline used to assume.
	// issue #1009: keep the parens UNescaped -- awk string literals need no
	// paren escaping, and mawk prints a literal `\(` where gawk/onetrueawk strip it.
	$chart_cmd = "awk '{\$1=\$1} 1' | awk -F ' ' '{print \$2 \" (\" \$3 \"),\" \$1}'";

	$alert_stats = array();
	$alert_stats[$alert_view] = array();

	// Skip processing hidden Stats
	if ($alert_view == 'dnsbl_stat') {
		$stat_hidden = $pfbdnsblstat;
	} elseif ($alert_view == 'dnsbl_reply_stat') {
		$stat_hidden = $pfbdnsblreplystat;
	} elseif ($alert_view == 'ip_block_stat') {
		$stat_hidden = $pfbblockstat;
	} elseif ($alert_view == 'ip_permit_stat') {
		$stat_hidden = $pfbpermitstat;
	} elseif ($alert_view == 'ip_match_stat') {
		$stat_hidden = $pfbmatchstat;
	}
	if (!empty($stat_hidden)) {
		$stat_hidden = array_flip($stat_hidden);
	}

	$window_groups = FALSE;
	if ($alert_view == 'dnsbl_stat' || $alert_view == 'dnsbl_reply_stat') {
		if ($stats_data) {
			$visible_stats = array_diff_key($stat_info, $stat_hidden);
			$unknown_msg = 'Unknown';
			// #3773: "Top Groups by Blocks" is a SQLite counter (cumulative, see the widget statistics below). In a bounded
			// window it counts the window's own events instead: the group is column 7 of dnsbl.log (keyed with the
			// b_type, column 6, so the widget statistics can leave IDN alerts out). A hidden panel is not scanned for,
			// and does not make the total computed.
			$scan_stats = $visible_stats;
			$window_groups = $alert_view == 'dnsbl_stat' && $stats_since !== NULL && !isset($stat_hidden['dnsblgpblock']);
			if ($window_groups) {
				$scan_stats['dnsblgpblock'] = 7;
			}
			$stats_log = pfb_core_log($alert_log, $log_error);
			if ($log_error !== NULL) {
				http_response_code(503);
				echo json_encode(['error' => ['code' => 'unavailable', 'message' => $log_error]]);
				exit;
			}
			$dns_stats = $scan_stats ? pfb_dns_stats($stats_log, $scan_stats, $unknown_msg, $stats_since) : ['stats' => [], 'chart' => []];
			$alert_stats[$alert_view] = $dns_stats['stats'];
			if ($visible_stats) {
				$alert_stats['count'][$alert_view] = $dns_stats['count'];
			}
			// Tables cut to their kept values; the windowed group panel is rebuilt from its rows below.
			$cut_stats = array_diff_key($dns_stats['distinct'] ?? [], ['dnsblgpblock' => TRUE]);
			if ($cut_stats) {
				$alert_stats['distinct'][$alert_view] = $cut_stats;
			}
			foreach ($dns_stats['chart'] as $hour => $count) {
				$date_hour = explode(' ', $hour, 2);
				$stats_timeline[] = ['edate' => $date_hour[0] . ' (' . ($date_hour[1] ?? '') . ')', 'ecount' => (int) $count];
			}
		}
	} else {
		// #3773: a range window is copied once to a private temp file that every pipeline below reads;
		// 'max' reads the whole log. A copy that fails for a log that exists (full /tmp) is logged and shown,
		// then reads as an absent log; a valid empty window is not a failure.
		$stats_log = pfb_core_log($alert_log, $log_error);
		if ($stats_since !== NULL && $stats_log !== '') {
			$window_log = pfb_stats_window_log($stats_log, $stats_since);
			if ($window_log === NULL) {
				pfb_logger("\npfblockerng_alerts: Stats time-window copy of [ {$alert_log} ] FAILED; this view shows no events\n", 2);
				$log_error = pfb_text('reports.error.window');
			}
			$stats_log = $window_log ?? '';
		}
		// Total entry count for this view is constant across every $stat_info
		// iteration (the log doesn't change mid-loop), so compute it once here
		// instead of once per iteration (issue #809). The per-iteration assignment
		// below stays IN the loop body -- if every stat type is hidden the loop body
		// never runs, so $alert_stats['count'] must stay unset for this view exactly
		// as it does today.
		// issue #1261: display-only total -- NULL (read failure) -> 0, same as the
		// exec()-era `?: 0` fallback (a legitimately-empty file also yields 0).
		$alert_log_total_count = file_exists($stats_log) ? (pfb_count_lines($stats_log) ?? 0) : 0;

		foreach ($stat_info as $stat_type => $column) {
			if (isset($stat_hidden[$stat_type])) {
				continue;
			}

			if (file_exists($stats_log)) {

				$cut_cmd = "{$pfb['cut']} -d ',' -f{$column}";

				$unknown_msg = 'Unknown';

				$agent_cmd = '';

				$stats = array();
				switch ($stat_type) {
					case 'ipdate':
						// ISO date/time has 1 space token (not the old 3-token
						// 'M j H:i:s'); the day bucket is the date field alone.
						// issue #1057: grep skips pre-ISO legacy lines (no digit-year prefix).
						// Sorted: a row that waited for its host's name comes after later ones (#4725).
						exec("{$lc_bytes}{$cut_cmd} {$stats_log} | {$pfb['grep']} -E '^[0-9]{4}-' | cut -d ' ' -f1 | {$su_cmd} 2>&1", $stats);
						$stats = array_reverse($stats);
						break;
					case 'ipchart':
						$chart_rows = [];
						exec("{$lc_bytes}{$cut_cmd} {$stats_log} | cut -d ':' -f1 | {$su_cmd} | {$chart_cmd} 2>&1", $chart_rows);
						foreach ($chart_rows as $chart_row) {
							$split = strrpos($chart_row, ',');
							if ($split !== FALSE) {
								$stats_timeline[] = ['edate' => substr($chart_row, 0, $split), 'ecount' => (int) substr($chart_row, $split + 1)];
							}
						}
						break;
					case 'ipsrcipin':
						exec("{$lc_bytes}{$cut_cmd},13,14,18 {$stats_log} | {$grep_cmd} ',out,' | {$sss_cmd} | {$pfb['sed']} 's/,in,/,/' 2>&1", $stats);
						break;
					case 'ipsrcipout':
						exec("{$lc_bytes}{$cut_cmd},13,14 {$stats_log} | {$grep_cmd} ',in,' | {$sss_cmd} | {$pfb['sed']} 's/,out,/,/' 2>&1", $stats);
						break;
					case 'ipdstipin':
						exec("{$lc_bytes}{$cut_cmd},13,14 {$stats_log} | {$grep_cmd} ',out,' | {$sss_cmd} | {$pfb['sed']} 's/,in,/,/' 2>&1", $stats);
						break;
					case 'ipdstipout':
						exec("{$lc_bytes}{$cut_cmd},13,14,18 {$stats_log} | {$grep_cmd} ',in,' | {$sss_cmd} | {$pfb['sed']} 's/,out,/,/' 2>&1", $stats);
						break;
					case 'ipsrcport':
						exec("{$lc_bytes}{$cut_cmd} {$stats_log} | {$su_cmd} | {$pfb['awk']} -F ' ' '\$2 <= 1024 || \$2 ~ /[a-zA-Z]/' | sort -nr 2>&1", $stats);
						break;
					case 'ipasn':
						// issue #1369 (ADR-38 Amendment 3): no back-compat for log entries --
						// only the new 23-field schema carries a plain ASN token at column 20
						// (unchanged position: the 2 new columns were appended AFTER it). A
						// pre-upgrade 21-field legacy row's column 20 is still the old
						// pipe-blob text, and any other field count is malformed either way --
						// gate on the exact new field count before extracting, so a legacy/
						// malformed row is skipped silently instead of polluting the Top ASN
						// count with blob noise. Issue #5134: a row Reputation is the reason of
						// has its /24 as one more column.
						$asn_rows = 'NF == 23 || NF == 24 && $23 ~ "^[0-9.]+/24$"';
						exec("{$lc_bytes}{$pfb['awk']} -F',' '{$asn_rows}' {$stats_log} | {$cut_cmd} | {$agent_cmd} {$su_cmd} | sort -nr 2>&1", $stats);
						break;
					default:
						exec("{$lc_bytes}{$cut_cmd} {$stats_log} | {$agent_cmd} {$su_cmd} | sort -nr 2>&1", $stats);
						break;
				}

				if (!empty($stats)) {
					foreach($stats as $key => $line) {

						// Remove last column for '-' and '+' indicator
						$eol = substr($line, -2);
						if ($eol == ' -' || $eol == ' +') {
							continue;
						}

						$data = array_map('trim', explode(' ', trim($line), 2));
						// issue #1792: a stat label of literally '0' is a real
						// label -- only a MISSING/empty field reads "Unknown".
						$alert_stats[$alert_view][$stat_type][pfb_is_empty($data[1] ?? NULL) ? $unknown_msg : $data[1]] = (int) $data[0];
					}
				}
				else {
					$alert_stats[$alert_view][$stat_type] = array();
				}
				// The exec is hoisted above the loop (issue #809); this assignment
				// stays here so an all-hidden $stat_info leaves $alert_stats['count']
				// unset for this view, exactly as before.
				$alert_stats['count'][$alert_view] = $alert_log_total_count;
			}
			else {
				$alert_stats[$alert_view][$stat_type]	= array();
				$alert_stats['count'][$alert_view]	= 0;
			}
		}
		if ($stats_since !== NULL && $stats_log !== '') {
			unlink($stats_log);
		}
	}

	// Collect DNSBL widget statistics
	if ($stats_data && $alert_view == 'dnsbl_stat') {
		$alert_stats[$alert_view]['dnsblgptotal'] = array();
		if (!$window_groups) {
			$alert_stats[$alert_view]['dnsblgpblock'] = array();
		}
		$disabled_groups = array();

		// The DNSBL groups, from Core (GetDNSBLStats, issue #4449); none while Core does not answer
		$answer = pfb_core_call('GetDNSBLStats', [], NULL, PFB_CORE_PAGE_TIMEOUT);
		$groups = pfb_update_core_failure($answer) === NULL ? ($answer['body']['groups'] ?? NULL) : NULL;
		if (is_array($groups)) {
			foreach ($groups as $res) {

				$res['groupname'] = pfb_filter($res['groupname'], PFB_FILTER_HTML, 'alerts widget stat');
				if (!empty($res['groupname'])) {
					if ($res['entries'] == 'disabled') {
						$res['entries']		= 0;
						$disabled_groups[$res['groupname']] = TRUE;	// the panel adds the note: the name is the filter of the row
					}

					$alert_stats[$alert_view]['dnsblgptotal'][$res['groupname']] = pfb_filter($res['entries'], PFB_FILTER_NUM, 'alerts widget stat', '0');
					if (!$window_groups) {
						$alert_stats[$alert_view]['dnsblgpblock'][$res['groupname']] = pfb_filter($res['counter'], PFB_FILTER_NUM, 'alerts widget stat', '0');
					}
				}
			}

			array_multisort($alert_stats[$alert_view]['dnsblgptotal'], SORT_DESC, 1);
			if (!$window_groups) {
				array_multisort($alert_stats[$alert_view]['dnsblgpblock'], SORT_DESC, 1);
			}
		}

		// #3773: a bounded window counted the groups from dnsbl.log keyed "group,b_type" (above). IDN homoglyph alerts
		// are not blocks (and never reach the SQLite counter), so they do not count here; rows without a group are no
		// group. Label the rest like the SQLite list does.
		if ($window_groups) {
			$group_blocks = array();
			foreach ($alert_stats[$alert_view]['dnsblgpblock'] as $key => $count) {
				$key = (string) $key;
				$split = strrpos($key, ',');
				if ($split === FALSE || substr($key, $split + 1) === 'Homoglyph_Alert') {
					continue;
				}
				$group = pfb_filter(substr($key, 0, $split), PFB_FILTER_HTML, 'alerts widget stat');
				if (empty($group)) {
					continue;
				}
				$group_blocks[$group] = ($group_blocks[$group] ?? 0) + $count;
			}
			arsort($group_blocks, SORT_NUMERIC);
			$alert_stats[$alert_view]['dnsblgpblock'] = $group_blocks;
		}
	}
}

if ($stats_data) {
	$stats_payload = [
		'total' => $alert_stats['count'][$alert_view] ?? NULL,
		'timeline' => $stats_timeline,
		'panels' => pfb_stats_panels(pfb_stats_definitions($alert_view, $stats_range), $alert_stats[$alert_view],
			$stat_hidden, $pfbmaxtable, $local_hosts, $alert_stats['distinct'][$alert_view] ?? [], $disabled_groups ?? []),
	];
	echo json_encode($stats_payload, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE);
	exit;
}


// HTML-encode a log/host-derived data token before it is folded into the
// Alerts/Reports table markup. Every value that originates from a parsed log
// line, a resolved/DHCP hostname, or an IDN conversion must pass through this
// at the point it enters cell markup, so HTML metacharacters render as text
// (the intentional static markup around it stays unencoded).
function pfb_hsc($value) {
	// ENT_SUBSTITUTE: without it, ANY invalid-UTF-8 byte anywhere in $value makes
	// htmlspecialchars() return '' -- blanking the WHOLE string, not just the offending
	// byte (issue #1814). With it, the invalid byte alone is replaced with U+FFFD and the
	// rest of the value still renders.
	$encoded = htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

	// Unicode bidirectional controls survive HTML encoding -- they are not metacharacters --
	// and reverse the display order of everything after them, so a log-derived domain, feed
	// name or hostname can render as something other than the bytes actually logged
	// (issue #2041). Config text never reaches here carrying one: pfb_sanitize_text() strips
	// \p{C} at the persist boundary (issue #1723). Log-derived values have no such gate.
	//
	// Stripped AFTER encoding, not before: ENT_SUBSTITUTE guarantees its output is valid
	// UTF-8, and preg_replace()'s /u modifier returns NULL on invalid input -- stripping
	// first would hand that NULL straight into the cell for exactly the malformed values
	// #1814 exists to keep rendering. No entity htmlspecialchars() emits is in this set, so
	// running after it cannot corrupt one.
	//
	// Only the bidi set, not all of \p{C}: this is the encode chokepoint for every Alerts
	// and Reports cell, and \p{C} would also take newlines and tabs out of values that may
	// legitimately carry them.
	// The marks (U+061C, U+200E, U+200F), the embedding/override set (U+202A-U+202E) and
	// the isolates (U+2066-U+2069). None carry textual content.
	$stripped = preg_replace('/[\x{061C}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', '', $encoded);

	return $stripped === NULL ? $encoded : $stripped;
}

// The status message of an Alerts whitelist or Lock/Unlock POST that cannot act: when a domain was posted but refused
// ($domain is '' after the operand gate), it names the posted value and why; otherwise $missing. The value goes in as
// posted, cut to its first 255 characters so a long post keeps the redirect short: the message reaches the page through
// the savemsg redirect, which escapes it once when it shows it.
function pfb_alerts_domain_error(string $verb, mixed $posted, string $domain, string $missing): string {
	if ($domain === '' && is_string($posted) && trim($posted) !== '') {
		$shown = mb_strlen($posted, 'UTF-8') > 255 ? pfb_truncate($posted, 255) . '...' : $posted;
		return $verb === 'Whitelist' ? pfb_text('reports.error.whitelist_name', ['name' => $shown])
		    : pfb_text('reports.error.lock_name', ['name' => $shown]);
	}
	return $missing;
}

// One operand of an action icon's `ACTION|operand|...` id: '%' and '|' percent-encoded, so a '|' in a logged name never
// splits it (pfb_alerts_id_operands() in the page script decodes each field), then HTML-encoded. Not with
// pfb_hsc(), which takes out the characters that a cell does not show: the operand is the name the action works on (#5871).
function pfb_alerts_id_token($value): string {
	return htmlspecialchars(strtr((string) $value, array('%' => '%25', '|' => '%7C')), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// Truncate a RAW log/host-derived token to $length CHARACTERS (never bytes), so a
// multibyte character straddling the cut survives whole instead of leaving a
// dangling lead byte for pfb_hsc()'s ENT_SUBSTITUTE to replace (issue #1815). An
// invalid byte within the kept prefix is still replaced with U+FFFD -- the same
// symbol pfb_hsc()'s ENT_SUBSTITUTE produces (issue #1814) -- by pinning
// mb_substitute_character() for the duration of the call; mb_substr()'s own
// default substitute ('?') would otherwise fabricate a character the input never
// carried. mb_substitute_character() is request-global state, so the prior value
// is restored on every exit path -- the finally is what makes that true for a
// throwing $value cast as well as the normal return.
function pfb_truncate($value, $length) {
	$prev = mb_substitute_character();
	mb_substitute_character(0xFFFD);
	try {
		return mb_substr((string) $value, 0, $length, 'UTF-8');
	} finally {
		mb_substitute_character($prev);
	}
}

// Compose the resolved-hostname stats cell for the IP src/dst-in stats. The raw
// hostname is attacker-influenceable, so HTML-encode it; a >45-char value is
// truncated for display with the full value kept in the title attribute.
// issue #1069: truncate the RAW value THEN encode -- encoding first then substr()
// can split a named entity (&quot; -> &qu) or a multibyte char.
function pfb_stat_hostname_cell($resolved) {
	$resolved = (string) $resolved;
	$full = pfb_hsc($resolved);
	if (mb_strlen($resolved, 'UTF-8') > 45) {
		$title = "title=\"{$full}\"";
		$cell  = pfb_hsc(pfb_truncate($resolved, 45)) . "<small>...</small>";
	} else {
		$title = '';
		$cell  = $full;
	}
	return "<br /><span {$title}><small>{$cell}</small></span>";
}

// The text of a filter field as it was typed, without the white space around it; '' when it holds a control character.
// Not HTML: pfSense's form escapes what it shows.
function pfb_alerts_filter_value($value): string {
	return $value === '0' ? '0' : htmlspecialchars_decode((string) pfb_filter($value, PFB_FILTER_HTML, 'alerts filter'));	// pfb_filter() takes 0 for no value
}

// The lists of filter fields without the empty fields, and without a list that has none left: which lists there are decides the view.
function pfb_alerts_filters(array $lists): array {
	return array_filter(array_map(static fn(array $fields): array => array_filter($fields, static fn($field): bool => !pfb_is_empty($field)), $lists));
}

// The regular expression of a filter field, without the '!' in front that inverts it.
function pfb_alerts_filter_regex(int $key, string $field): string {
	$field_regex = str_replace('/', '\/', str_replace('\/', '/', str_starts_with($field, '!') ? substr($field, 1) : $field));
	if (strpos($field_regex, '(') !== FALSE) {
		$field_regex = str_replace('(', '\(', str_replace('\(', '(', $field_regex));
		$field_regex = str_replace(')', '\)', str_replace('\)', ')', $field_regex));
	}
	if (strpos($field_regex, '[') !== FALSE) {
		$field_regex = str_replace(']', '\]', str_replace('\]', ']', $field_regex));
		$field_regex = str_replace('[', '\[', str_replace('\[', '[', $field_regex));
	}

	// Remove 'AS' characters from ASN queries
	if ($key == 18) {
		$field_regex = str_ireplace('AS', '', $field_regex);
	}
	return "/{$field_regex}/" . ($key === 24 ? '' : 'i');	// Stats counts distinct agent spellings.
}

// The name of a filter field, as the page shows it.
function pfb_alerts_filter_label(int $list, int $key): string {
	return match ("{$list}.{$key}") {
		'0.0'	=> pfb_text('reports.filter.ip.rule_number_only'),
		'0.2'	=> pfb_text('reports.filter.ip.interface'),
		'0.6'	=> pfb_text('reports.filter.ip.protocol'),
		'0.7'	=> pfb_text('reports.filter.ip.source_address'),
		'0.8'	=> pfb_text('reports.filter.ip.destination_address'),
		'0.9'	=> pfb_text('reports.filter.ip.source_port'),
		'0.10'	=> pfb_text('reports.filter.ip.destination_port'),
		'0.12'	=> pfb_text('reports.filter.ip.geoip'),
		'0.13'	=> pfb_text('reports.filter.ip.alias'),
		'0.15'	=> pfb_text('reports.filter.ip.feed'),
		'0.16'	=> pfb_text('reports.filter.ip.destination_hostname'),
		'0.17'	=> pfb_text('reports.filter.ip.source_hostname'),
		'0.18'	=> pfb_text('reports.filter.ip.asn'),
		'0.99'	=> pfb_text('reports.filter.ip.date'),
		'1.2'	=> pfb_text('reports.filter.dnsbl.interface'),
		'1.7'	=> pfb_text('reports.filter.dnsbl.source_address'),
		'1.8'	=> pfb_text('reports.filter.dnsbl.domain'),
		'1.13'	=> pfb_text('reports.filter.dnsbl.group'),
		'1.15'	=> pfb_text('reports.filter.dnsbl.feed'),
		'1.17'	=> pfb_text('reports.filter.dnsbl.source_hostname'),
		'1.19'	=> pfb_text('reports.filter.dnsbl.blocking_type'),
		'1.20'	=> pfb_text('reports.filter.dnsbl.blocking_mode'),
		'1.21'	=> pfb_text('reports.filter.dnsbl.transport'),
		'1.22'	=> pfb_text('reports.filter.dnsbl.receiving_ip'),
		'1.23'	=> pfb_text('reports.filter.dnsbl.receiving_interface'),
		'1.24'	=> pfb_text('reports.filter.dnsbl.stats_agent'),
		'1.99'	=> pfb_text('reports.filter.dnsbl.date'),
		'2.81'	=> pfb_text('reports.filter.reply.type'),
		'2.82'	=> pfb_text('reports.filter.reply.original_record'),
		'2.83'	=> pfb_text('reports.filter.reply.dns_record'),
		'2.84'	=> pfb_text('reports.filter.reply.ttl'),
		'2.85'	=> pfb_text('reports.filter.reply.domain'),
		'2.86'	=> pfb_text('reports.filter.reply.source_ip'),
		'2.87'	=> pfb_text('reports.filter.reply.resolved_ip'),
		'2.88'	=> pfb_text('reports.filter.reply.geoip'),
		'2.89'	=> pfb_text('reports.filter.reply.date'),
		'2.90'	=> pfb_text('reports.filter.reply.transport'),
		'2.91'	=> pfb_text('reports.filter.reply.receiving_ip'),
		'2.92'	=> pfb_text('reports.filter.reply.receiving_interface'),
		default	=> '',
	};
}

// What the page says about each filter that is not a valid regular expression, as HTML.
function pfb_alerts_filter_errors(array $lists): array {
	$errors = array();
	foreach ($lists as $list => $fields) {
		foreach ($fields as $key => $field) {
			if (@preg_match(pfb_alerts_filter_regex($key, $field), '') === FALSE) {
				$errors[] = pfb_text_html('reports.filter.invalid', ['field' => pfb_alerts_filter_label($list, $key), 'value' => $field]);
			}
		}
	}
	return $errors;
}

// Function to Filter Alerts report on user defined input. An expression that is not valid is not applied: pfb_alerts_filter_errors() names it.
function pfb_match_filter_field($flent, $fields) {

	foreach ($fields ?? array() as $key => $field) {
		$value = $key == 18 ? str_ireplace('AS', '', (string) $flent[$key]) : $flent[$key];
		$found = @preg_match(pfb_alerts_filter_regex($key, $field), $value);
		if ($found === FALSE && preg_last_error() === PREG_INTERNAL_ERROR) {
			continue;	// it does not compile; one that only runs into a limit of PCRE does not match
		}
		if ((bool) $found === str_starts_with($field, '!')) {
			return FALSE;
		}
	}
	return TRUE;
}

/* Render-time attribution model (docs/misc/alerts-reports-pipeline.md; perf: issue #809)

   The logs already carry full event-time attribution: the pfB-DNS gateway writes the DNSBL/
   DNS-reply verdicts, and Core (go/pfb_core/eventlog) resolves the bare
   pf event into rule/feed/GeoIP/rDNS/ASN once, at event time.
   DNSBL rows therefore render their logged fields directly — no render-time lookup.
   Issue #1349 removed the retired per-row re-check and drill machinery. Only
   the IP converter still re-checks the logged attribution against the CURRENT feed state
   (drift strikethrough + icon decisions): it asks Core (CheckListed), once for all the rows of a
   table (pfb_ip_prefetch()). See the doc before changing lookup ordering or caching here. */

// Function to collect DNSBL Log event details based on Blocking mode field
function dnsbl_log_details($fields) {
	global $clists;

	$isTLD = $isCNAME = $isPython = $isExclusion = FALSE;
	$pfb_python = $wt_line = '';

	if (strpos($fields[5], 'TLD') !== FALSE) {
		$isTLD		= TRUE;
	}
	if (strpos($fields[5], '_CNAME') !== FALSE) {
		$isCNAME	= TRUE;
		$pfb_python	= "&nbsp;<i class=\"fa-solid fa-bolt\" title=\"" . pfb_text_html('reports.icon.cname') . "\"></i>";
	}
	if (strpos($fields[5], 'Python') !== FALSE) {
		$isPython	= TRUE;
		$pfb_python	= "&nbsp;<i class=\"fa-solid fa-bolt\" title=\"" . pfb_hsc($fields[5]) . "\"></i>";
	}

	// Select blocked Domain or Evaluated Domain
	$qdomain = $fields[2];
	if ($isTLD || $isCNAME) {
		$qdomain = pfb_row_evaluated($fields);
	}

	// Determine if blocked Domain is a TLD Exclusion, which only Wildcard Blocking and Adblock rules read (issues #6162, #6742)
	if ($isTLD && !pfb_row_blocked_below($fields) && isset($clists['tld_wildcard_exclusion']['data'][$fields[7]])) {
		$wt_line = rtrim($clists['tld_wildcard_exclusion']['data'][$fields[7]], "\x00..\x1F");
		$isExclusion = TRUE;
	}

	return array($isTLD, $isCNAME, $isPython, $isExclusion, $pfb_python, $qdomain, $wt_line);
}


/** The evaluated domain of a dnsbl.log row; the name that was asked for where Core logs no name but a label and what it looks like, `xn--… [decoded] scripts` (issue #5904). */
function pfb_row_evaluated(array $fields): string {
	return str_contains($fields[7], ' ') ? strtolower($fields[2]) : $fields[7];
}

/** Whether the list of a dnsbl.log row blocks what is below a domain by itself, not through Wildcard Blocking; so did the former TLD Blacklist, `DNSBL_TLD`. */
function pfb_row_blocked_below(array $fields): bool {
	return $fields[6] === 'DNSBL_TLD' || pfb_feed_blocks_below($fields[8]);
}

// Function to determine Whitelist type for DNSBL and DNS Reply
function dnsbl_whitelist_type($fields, $clists, $isExclusion, $isTLD) {
	global $pfb;

	// A Group Policy blocked it (issue #1617): TLD Exclusion here is Baseline's, which its block does not read, and what
	// Baseline allows lifts only what a feed or a setting of the policy blocks (issue #6096), not what the user blocks in it
	$policy		= $fields[14] ?? '';
	$policy_name	= $policy === '' ? '' : pfb_policy_group_takers()[$policy] ?? NULL;
	if ($policy_name === NULL) {
		return array('', '', FALSE);	// deleted since, or Bypass All
	}
	$own_block	= $policy !== '' && pfb_feed_blocks_below((string) strstr("{$fields[8]}#", '#', TRUE));	// a Custom Source; one of regexes has the pattern after a #
	$isExclusion	= $isExclusion && $policy === '';

	$isWhitelist_found = FALSE;

	// HTML-encoded copies of the log-derived tokens that get folded into the
	// title/id/href markup below (the raw values are still used for lookups).
	$h_f2		= pfb_hsc($fields[2]);
	$h_f6		= pfb_hsc($fields[6]);
	$h_f7		= pfb_hsc($fields[7]);
	$h_f8		= pfb_hsc($fields[8]);

	$note = pfb_text_html('reports.note') . '&emsp;';
	$ex_dom = $s_txt = '';
	if ($isExclusion) {
		$wt_line = rtrim(array_get_path($clists, "tld_wildcard_exclusion/data/{$fields[7]}", ''), "\x00..\x1F");
		$h_wt_line = pfb_hsc($wt_line);
		$s_txt  = $note . pfb_text_html('reports.exclusion.listed') . "\n\n"
			. pfb_text_html('reports.exclusion.entry') . "&emsp;[ {$h_wt_line} ]\n\n"
			. '&#8226; ' . pfb_text_html('reports.exclusion.when') . "\n"
			. '&#8226; ' . pfb_text_html('reports.exclusion.remove');

		$ex_dom = '&nbsp;<i class="fa-regular fa-trash-can no-confirm icon-pointer" id="DNSBLWT|'
			. 'delete_exclusion|' . pfb_alerts_id_token($fields[7]) . '" title="' . $s_txt . '"></i>';
	}

	// What "+" adds: the name asked of a row of a policy, as the TLD Exclusion List that the choices for a zone are about is Baseline's, and of a row that a list
	// blocked with what is below; else the evaluated domain, which of Wildcard Blocking is the zone.
	$asked = strtolower($fields[2]);
	$for_asked = $policy !== '' || ($isTLD && pfb_row_blocked_below($fields));
	$adds = $for_asked ? $asked : pfb_row_evaluated($fields);
	$h_adds = pfb_hsc($adds);
	$add_id = 'DNSBLWT|add|' . pfb_alerts_id_token($adds) . '|' . pfb_alerts_id_token($fields[8]);
	$isZone = $isTLD && !$for_asked && !$isExclusion;	// its choices are the wildcard and the TLD Exclusion List

	$options = pfb_text_html('reports.whitelist.confirm', [], ['domain' => $h_adds]) . "\n\n"
		. $note . pfb_text_html('reports.whitelist.next_update') . "\n"
		. '&emsp;&emsp;&emsp;&nbsp;' . pfb_text_html('reports.whitelist.cnames') . "\n\n"
		. pfb_text_html('reports.whitelist.options') . "\n\n"
		. pfb_text_html('reports.whitelist.option.wildcard', [], ['domain' => $h_adds]) . "\n"
		. ($isZone ? pfb_text_html('reports.whitelist.option.exclude', [], ['domain' => $h_adds]) : pfb_text_html('reports.whitelist.option.only', [], ['domain' => $h_adds])) . "\n";
	$blocked = pfb_text_html('reports.fact.blocked_domain') . "&emsp;&emsp;[ {$h_f2} ]\n"
		. pfb_text_html('reports.fact.evaluated_domain') . "&emsp;&nbsp;[ {$h_f7} ]\n\n"
		. pfb_text_html('reports.fact.dnsbl_group') . "&emsp;[ {$h_f6} ]\n"
		. pfb_text_html('reports.fact.dnsbl_feed') . "&emsp;&nbsp;&nbsp;[ {$h_f8} ]\n\n";

	// Issue #6162: what the user allows, by the name that was asked for. A DNS Reply row has no evaluated domain: there only its own entry counts.
	$supp_dom = '';
	$entry = $by = '';
	foreach ($policy === '' ? array('') : ($own_block ? array($policy) : array($policy, '')) as $by) {	// the policy's own (issue #6111), then Baseline's where that lifts the block
		$allowed = $by === '' ? $clists['dnsblwhitelist']['data'] ?? array() : $clists['dnsblpolicies'][$by] ?? pfb_whitelisted($by);
		$entry = pfb_whitelist_entry($asked, $allowed, $fields[7] !== '');
		if ($entry === '' && str_contains($fields[5], '_CNAME')) {	// Core also lets an answer through whose CNAME target is allowed; a row of a zone has the zone, not the target below it
			$entry = pfb_whitelist_entry($fields[7], $isTLD ? array_filter($allowed, static fn(int|string $of): bool => str_starts_with((string) $of, '.'), ARRAY_FILTER_USE_KEY) : $allowed);
		}
		if ($entry !== '') {
			break;
		}
	}
	if ($entry !== '') {
		static $audience = array();	// by policy and entry, as a page has many rows of one name
		$also = $by === '' ? '' : $audience["{$by} {$entry}"] ??= pfb_policy_entry_audience($by, $entry);
		$isWhitelist_found = $by === '';	// the lock icon that this changes is for every client
		$h_line = pfb_hsc(rtrim($allowed[$entry], "\x00..\x1F"));
		$s_txt = $note . ($by === '' ? pfb_text_html('reports.whitelist.permitted') : pfb_text_html('reports.whitelist.permitted_policy', ['policy' => $policy_name])) . "\n\n"
			. pfb_text_html('reports.fact.whitelisted') . "&emsp;[ {$h_line} ]" . pfb_hsc($also === '' ? '' : " {$also}") . "\n\n"
			. ($by === '' ? pfb_text_html('reports.whitelist.remove') : pfb_text_html('reports.whitelist.remove_policy', ['policy' => $policy_name]));
		$supp_dom = '<i class="fa-solid fa-trash-can no-confirm icon-pointer" id="DNSBLWT|'
			. ($entry[0] === '.' ? 'delete_domainwildcard|' : 'delete_domain|') . pfb_alerts_id_token($entry[0] === '.' ? $entry : pfb_alerts_whitelist_name($entry))
			. ($by === '' ? '' : '||' . pfb_alerts_id_token($by)) . '" title="' . $s_txt . '"></i>';
	}
	elseif ($policy !== '' && $fields[6] !== 'Unknown') {
		$s_txt = $note . ($own_block ? pfb_text_html('reports.blocked.by_policy_own', ['policy' => $policy_name]) : pfb_text_html('reports.blocked.by_policy', ['policy' => $policy_name])) . "\n\n{$blocked}{$options}";
		$supp_dom = '<i class="fa-solid fa-plus icon-pointer" id="' . $add_id . '||' . pfb_alerts_id_token($policy) . ($own_block ? '' : '|everyone') . '" title="' . $s_txt . '"></i>';
	}
	elseif ($isTLD && $for_asked) {
		$s_txt = $note . pfb_text_html('reports.blocked.by_list') . "\n\n{$blocked}{$options}";
		$supp_dom = '<i class="fa-solid fa-plus-circle icon-pointer" id="' . $add_id . '" title="' . $s_txt . '"></i>';
	}
	// Root Domain blocking all Sub-Domains and is not in TLD Exclusion
	elseif ($isTLD) {
		$s_txt = $note . pfb_text_html('reports.blocked.by_wildcard') . "\n\n{$blocked}{$options}";
		$supp_dom = '<i class="fa-solid ' . ($isExclusion ? 'fa-plus' : 'fa-plus-circle') . ' icon-pointer" id="' . $add_id . ($isZone ? '|TLD' : '')
			. '" title="' . $s_txt . '"></i>';
	}
	// No Whitelist Icon for 'Unknown'
	elseif ($fields[6] != 'Unknown') {
		$supp_dom = '<i class="fa-solid fa-plus icon-pointer" id="' . $add_id . '" title="' . $options . '"></i>';
	}

	return array ($supp_dom, $ex_dom, $isWhitelist_found);
}


/**
 * `|alias…` suffix for PFBIPSUP / PFBIPWHITE ids from one family's `$clists` entry.
 * Shared by the event-table Exempt icon and the Unlocked panel.
 */
function pfb_alerts_permit_option_suffix($family): string
{
	if (!is_array($family) || empty($family['options']) || !is_array($family['options'])) {
		return '';
	}
	return '|' . implode('|', array_map('pfb_alerts_id_token', $family['options']));
}


/**
 * Action icons for one Unlocked IPs/Domains panel row (Alerts tab).
 * Temporary unlock and permanent whitelist/exemption stay independent (issue #1526).
 *
 * Confirm-dialog titles shadow the event-table copies in convert_ip_log()
 * `$supp_ip_txt` and dnsbl_whitelist_type() `$s_txt`, shortened for the panel
 * (no feed/eval-IP, no forced-update / CNAME parenthetical).
 *
 * $lock marks a domain's temporary lock (issue #1508): its row offers to end the lock, and no "+" (it is whitelisted).
 *
 * @return array{alert: string, unlock: string, supp: string}
 */
function pfb_alerts_unlocked_entry_actions(string $kind, string $entry, string $type, array $clists, bool $lock = FALSE): array
{
	$h_entry = pfb_hsc($entry);
	$h_type  = pfb_hsc($type);
	$id_ops  = pfb_alerts_id_token($entry) . '|' . pfb_alerts_id_token($type);

	if ($kind === 'ip') {
		$unlock = '<i class="fa-solid fa-unlock text-primary" id="IPLCK|' . $id_ops
			. '" title="' . pfb_text_html('reports.icon.relock_ip', [], ['ip' => $h_entry]) . '"></i>';
		$alert = '<a class="fa-solid fa-info icon-pointer" target="_blank" rel="noopener noreferrer"'
			. ' href="/pfblockerng/pfblockerng_threats.php?host='
			. $h_entry . '" title="' . pfb_text_html('reports.icon.lookup_ip', [], ['ip' => $h_entry]) . '"></a>';
		$vtype = (strpos($entry, ':') !== FALSE) ? '6' : '4';
		$permit_option = pfb_alerts_permit_option_suffix($clists['ipwhitelist' . $vtype] ?? NULL);
		$supp_txt = pfb_text_html('reports.note') . '&emsp;' . pfb_text_html('reports.ip.unlocked', [], ['version' => $vtype]) . "\n\n"
			. pfb_text_html('reports.fact.ip') . "&emsp;[ {$h_entry} ]\n"
			. pfb_text_html('reports.fact.ip_alias') . "&emsp;[ {$h_type} ]\n\n"
			. pfb_text_html('reports.whitelist.options') . "\n\n"
			. pfb_text_html('reports.ip.option.exempt_short') . "\n"
			. pfb_text_html('reports.ip.option.permit_short') . "\n\n"
			. pfb_text_html('reports.confirm.ok');
		$supp = '<i class="fa-solid fa-plus icon-pointer" id="PFBIPSUP|' . 'add|' . $id_ops . $permit_option
			. '" title="' . $supp_txt . '"></i>';
		return array('alert' => $alert, 'unlock' => $unlock, 'supp' => $supp);
	}

	$alert = '<a class="fa-solid fa-info icon-pointer" target="_blank" rel="noopener noreferrer"'
		. ' href="/pfblockerng/pfblockerng_threats.php?domain='
		. rawurlencode($entry) . '" title="' . pfb_text_html('reports.icon.lookup_domain', [], ['domain' => $h_entry]) . '"></a>';
	if ($lock) {
		$unlock = '<i class="fa-solid fa-lock text-warning" id="DNSBL_REULCK|' . $id_ops
			. '" title="' . pfb_text_html('reports.icon.end_lock', [], ['domain' => $h_entry]) . '"></i>';
		$supp = '';
	} else {
		$unlock = '<i class="fa-solid fa-unlock text-primary" id="DNSBL_LCK|' . $id_ops
			. '" title="' . pfb_text_html('reports.icon.relock_domain', [], ['domain' => $h_entry]) . '"></i>';
		$supp_txt = pfb_text_html('reports.whitelist.confirm', [], ['domain' => $h_entry]) . "\n\n"
			. pfb_text_html('reports.note') . '&emsp;' . pfb_text_html('reports.whitelist.next_update') . "\n\n"
			. (pfb_policy_group_takers() === array() ? '' : pfb_text_html('reports.unlocked.baseline') . "\n\n")
			. pfb_text_html('reports.whitelist.options') . "\n\n"
			. pfb_text_html('reports.whitelist.option.wildcard', [], ['domain' => $h_entry]) . "\n"
			. pfb_text_html('reports.whitelist.option.only', [], ['domain' => $h_entry]) . "\n";
		$supp = '<i class="fa-solid fa-plus icon-pointer" id="DNSBLWT|' . 'add|'
			. $id_ops . '" title="' . $supp_txt . '"></i>';
	}

	return array('alert' => $alert, 'unlock' => $unlock, 'supp' => $supp);
}


// Metadata is an event snapshot, never reconstructed from today's interface map.
function pfb_report_listener($ip, $interface): array {
	$canonical = pfb_dns_canonical_ip($ip);
	if ($canonical === NULL) {
		return array('—', '—');
	}
	$ip = pfb_ipv4_from_mapped($canonical) ?? $canonical;
	if ($ip === '0.0.0.0') {
		return array('—', '—');
	}
	$interface = $interface !== '' && pfb_dns_listener_label_valid($interface) ? $interface : '—';
	return array($ip, $interface);
}

// Function to convert dnsbl.log -> Reports Tab
function convert_dnsbl_log($mode, $fields) {
	global $pfb, $pfb_webgui_dark, $local_hosts, $dnsbl_int, $filterfieldsarray, $clists, $dnsbl_unlock, $dup, $counter,
		$pfbentries, $skipcount, $dnsblfilterlimit, $dnsblfilterlimitentries;

	if ($dnsblfilterlimit) {
		return TRUE;
	}

	// Counter/limit gate (issue #809): the non-filter limit check runs first,
	// unconditionally. The filter-mode limit gate stays after the filter-MATCH gate
	// below -- it only trips on rows that pass the match, so hoisting it would
	// mis-flag a post-limit tail of non-matching rows.
	if (!$pfb['filterlogentries'] &&
		$counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : 'DNSBL'] >= $pfbentries) {
		$dnsblfilterlimit = TRUE;
		return TRUE;
	}

	/* dnsbl.log Fields Reference

		[0]	= DNSBL prefix - Python mode: 'DNSBL-python' | Unbound Mode: 'DNSBL-Full', 'DNSBL-1x1' or 'DNSBL-HTTPS'
		[1]	= Date/Timestamp
		[2]	= Domain name
		[3]	= Source IP
		[4]	= DNSBL Type - Python mode: 'Python', 'HSTS' Suffix A/AAAA | Unbound Mode: URL/Referer/URI/Agent String
		[5]	= DNSBL Mode - 'DNSBL', 'TLD', 'DNSBL TLD' Suffix A/AAAA/CNAME
		[6]	= Group Name
		[7]	= Evaluated Domain/TLD
		[8]	= Feed Name
		[9]	= Duplicate ID indicator / Count
		[10]	= Query Type - Python mode only: 'A', 'AAAA', 'ANY', ... (absent on older/Unbound-mode lines, where A/AAAA is carried in the b_type suffix [5])
		[14]	= ID of the Group Policy that decided (absent when Baseline did)

	pfbalertdnsbl fields array reference (Used for filter functionality)

		[2]	= Interface
		[7]	= SRC IP address
		[8]	= Domain name
		[13]	= Group Name
		[15]	= Feed Name
		[19]	= DNSBL Type 
		[20]	= DNSBL Mode
		[99]	= Date/Timestamp		*/
	if (count($fields) < 10) {
		return FALSE;
	}
	$transport = pfb_dns_transport($fields[11] ?? NULL);
	$transport_display = $transport === 'Unknown' ? '—' : $transport;
	list($listener_ip, $listener_interface) = pfb_report_listener($fields[12] ?? NULL, $fields[13] ?? NULL);
	$listener_ip_display = pfb_hsc($listener_ip);
	$listener_interface_display = pfb_hsc($listener_interface);

	// Remove 'Unknown' for Agent field
	if ($fields[4] == 'Unknown') {
		$fields[4] = '';
	}

	// Upstream DNS block (logged by _log_upstream_block; not a local feed entry).
	$isUpstream = ($fields[5] === 'Upstream_Block');

	// Determine event parameters
	list ( $isTLD, $isCNAME, $isPython, $isExclusion, $pfb_python, $qdomain ) = dnsbl_log_details($fields);

	// Determine Whitelist type
	list ( $supp_dom, $ex_dom, $isWhitelist_found ) = dnsbl_whitelist_type($fields, $clists, $isExclusion, $isTLD);

	// ADR-65: rows render their OWN logged fields -- the render-time re-check
	// against the (retired) interchange files is gone; no group/feed/mode/domain
	// drift refinement runs here anymore.

	// Upstream block: override icon to cloud (uses raw fields[7]/[8] before truncation below).
	if ($isUpstream) {
		$pfb_python = "&nbsp;<i class=\"fa-solid fa-cloud\" title=\"" . pfb_text_html('reports.icon.upstream', [], ['name' => pfb_hsc($fields[7]), 'server' => pfb_hsc($fields[8])]) . "\"></i>";
	}

	// Filter Field array
	$pfbalertdnsbl = array();

	// Determine interface name based on Source IP address
	$pfbalertdnsbl[2] = 'LAN';		// Define LAN Interface as 'default'
	if (!empty($dnsbl_int)) {
		foreach ($dnsbl_int as $subnet) {
			if (strpos($fields[3], 'Unknown') !== FALSE) {
				$pfbalertdnsbl[2] = 'Unknown';
				break;
			} elseif (ip_in_subnet($fields[3], $subnet[0])) {
				$pfbalertdnsbl[2] = pfb_hsc($subnet[1]);
				break;
			}
		}
	}

	// SRC IP Address and Hostname
	$hostname = array_key_exists($fields[3], $local_hosts) ? $local_hosts[$fields[3]] : '';
	$logged = array(17 => $hostname);	// what the filter compares, where the cell is shortened or has markup
	if (!empty($hostname)) {
		$h_title		= '';
		if (mb_strlen($hostname, 'UTF-8') >= 25) {
			$h_title	= pfb_hsc($hostname);
			$hostname	= pfb_hsc(pfb_truncate($hostname, 24)) . "<small>...</small>";
		} else {
			$hostname	= pfb_hsc($hostname);
		}

		$pfbalertdnsbl[7]	= pfb_hsc($fields[3]);
		$pfbalertdnsbl[17]	= "<span title=\"{$h_title}\">{$hostname}</span>";
	} else {
		$pfbalertdnsbl[7]	= pfb_hsc($fields[3]);
		$pfbalertdnsbl[17]	= '';
	}

	$f2 = $fields[2];
	if (strpos($f2, 'xn--') !== FALSE) {
		$f2 = "{$f2} [" . idn_to_utf8($f2) . "]";
	}
	$logged[8] = $f2;
	if (mb_strlen($f2, 'UTF-8') >= ($mode != 'Unified' ? 60 : 40)) {
		$f2 = pfb_hsc(pfb_truncate($f2, ($mode != 'Unified' ? 59 : 39))) . "<small>...</small>";
	} else {
		$f2 = pfb_hsc($f2);
	}

	if ($isCNAME) {
		$f7 = $fields[7];
		if (strpos($f7, 'xn--') !== FALSE) {
			$f7		= "{$f7} [" . idn_to_utf8($f7) . "]";
		}
		$logged[8] .= " {$f7}";
		if (mb_strlen($f7, 'UTF-8') >= ($mode != 'Unified' ? 52 : 32)) {
			$f7		= pfb_hsc(pfb_truncate($f7, ($mode != 'Unified' ? 51 : 31))) . "<small>...</small>";
		} else {
			$f7		= pfb_hsc($f7);
		}
		$pfbalertdnsbl[8]	= pfb_text_html('reports.row.domain', [], ['domain' => $f2]) . '<br />' . pfb_text_html('reports.row.cname', [], ['domain' => $f7]);
	} else {
		$pfbalertdnsbl[8]	= "{$f2}";
	}

	$f_g_title = '';

	// Add Title - Header line to Feed/Group
	if ($fields[6] == 'Unknown') {
		if ($isTLD) {
			$f_g_title = pfb_text_html('reports.feed.none.tld', [], ['domain' => pfb_hsc($fields[7])]);
		} else {
			$f_g_title = pfb_text_html('reports.feed.none');
		}
	}
	else {
		$f_g_title = pfb_text_html('reports.feed.title');
	}

	if (!empty($fields[8])) {
		$f_g_title .= '&#013;' . pfb_text_html('reports.feed.name', [], ['feed' => pfb_hsc($fields[8])]);
	}
	if (!empty($fields[6])) {
		$f_g_title .= '&#013;' . pfb_text_html('reports.feed.group', [], ['group' => pfb_hsc($fields[6])]);
	}

	$pfbalertdnsbl[13]	= pfb_hsc($fields[6]);
	$pfbalertdnsbl[15]	= pfb_hsc($fields[8]);

	// Group the Feed/Group cell by record; no previous value to strike anymore (ADR-65).
	$feed_group_cell = pfb_dnsbl_feed_group_cell('', pfb_hsc($fields[8]), '', pfb_hsc($fields[6])) . pfb_policy_log_note(array_slice($fields, 14));

	// Query type suffix (Python mode logs the record type as field [10]; older
	// Unbound-mode lines carry it in the b_type suffix [5] and lack field [10]).
	$qtype_sfx = '';
	if (isset($fields[10])) {
		$qtype = trim($fields[10]);
		if ($qtype != '' && $qtype != 'Unknown') {
			$qtype_sfx = " | " . pfb_hsc($qtype);
		}
	}

	$logged[24] = pfb_dnsbl_stats_agent($fields[4]);
	$logged[19] = $fields[0] . (empty($fields[4]) ? '' : " | {$fields[4]}") . htmlspecialchars_decode($qtype_sfx);
	if (!empty($fields[4])) {
		if (mb_strlen($fields[4], 'UTF-8') >= 25) {
			$f4 = pfb_hsc(pfb_truncate($fields[4], 24)) . "<small>...</small>";
			$fields[4] = "<span title=\"" . pfb_hsc($fields[4]) . "\">{$f4}</span>";
		} else {
			$fields[4] = pfb_hsc($fields[4]);
		}
		$pfbalertdnsbl[19] = pfb_hsc($fields[0]) . " | {$fields[4]}{$qtype_sfx}";
	} else {
		$pfbalertdnsbl[19] = pfb_hsc($fields[0]) . "{$qtype_sfx}";
	}

	$pfbalertdnsbl[20]	= pfb_hsc($fields[5]);
	$pfbalertdnsbl[21]	= $transport_display;
	$pfbalertdnsbl[22]	= $listener_ip;
	$pfbalertdnsbl[23]	= $listener_interface;

	$pfbalertdnsbl[99]	= pfb_hsc($fields[1]);	// Timestamp

	// If alerts filtering is selected, process filters as required. ADR-65: a
	// feed/group-name filter now matches the LOGGED value ($pfbalertdnsbl is built
	// straight from $fields), not a re-derived current one.
	if ($pfb['filterlogentries']) {
		if (empty($filterfieldsarray[1])) {
			return TRUE;
		}
		if (!pfb_match_filter_field($logged + array_map('htmlspecialchars_decode', $pfbalertdnsbl), $filterfieldsarray[1])) {	// its cells are HTML
			return FALSE;
		}
		if ($dnsblfilterlimitentries != 0 && $counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : 'DNSBL'] >= $dnsblfilterlimitentries) {
			$dnsblfilterlimit = TRUE;
			return TRUE;
		}
	}
	$counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : 'DNSBL']++;

	// Determine Whitelist type
	list($supp_dom, $ex_dom, $isWhitelist_found) = dnsbl_whitelist_type($fields, $clists, $isExclusion, $isTLD);

	// Lock/Unlock Domain Icon
	$s_txt = '';
	$unlock_dom = '&nbsp;&nbsp;&nbsp;';


	$note = "\n\n" . pfb_text_html('reports.note') . '&emsp;';
	$tnote = $note . '&#8226; ' . pfb_text_html('reports.unlock.note.domain') . "\n"
		. '&emsp;&emsp;&emsp;&nbsp;&#8226; ' . pfb_text_html('reports.unlock.note.domain_details') . "\n"
		. '&emsp;&emsp;&emsp;&nbsp;&#8226; ' . pfb_text_html('reports.unlock.note.cache');

	if ($isPython) {
		$unlock_type = 'python';
	} else {
		$unlock_type = $fields[5];
	}

	// issue #6271: the name the client asked for, not the evaluated one: an unlock reaches no name below it but its www.
	$asked		= strtolower($fields[2]);	// the log has the client's spelling, unlocks are in lower case
	$h_asked	= pfb_hsc($asked);
	$id_ops		= pfb_alerts_id_token($asked) . '|' . pfb_alerts_id_token($unlock_type);

	$allowed	= $isWhitelist_found ? $note . pfb_text_html('reports.whitelist.permitted') . "\n\n" : '';

	if (!isset($dnsbl_unlock[$asked])) {
		if ($isWhitelist_found) {
			$s_txt = $allowed . pfb_text_html('reports.fact.domain') . "&emsp;[ {$h_asked} ]\n\n"
				. pfb_text_html('reports.icon.relock_whitelisted');

			$unlock_dom = '<i class="fa-solid fa-unlock text-warning" id="DNSBL_RELCK|'
					. $id_ops . '" title="' . $s_txt . '"></i>';
		}
		else {
			$unlock_dom = '<i class="fa-solid fa-lock text-danger" id="DNSBL_ULCK|'
					. $id_ops
					. '" title="' . pfb_text_html('reports.icon.unlock_domain', [], ['domain' => $h_asked]) . $tnote . '" ></i>';
		}
	} else {
		if (isset($dnsbl_unlock[$asked]['lock'])) {
			$s_txt = $allowed . pfb_text_html('reports.fact.domain') . "&emsp;[ {$h_asked} ]\n\n"
				. pfb_text_html('reports.icon.end_lock_whitelisted');

			$unlock_dom = '<i class="fa-solid fa-lock text-warning" id="DNSBL_REULCK|'
				. $id_ops . '" title="' . $s_txt . '"></i>';
		}
		else {
			$unlock_dom = '<i class="fa-solid fa-unlock text-primary" id="DNSBL_LCK|'
				. $id_ops . '" title="'
				. pfb_text_html('reports.icon.relock_domain', [], ['domain' => $h_asked]) . $tnote . '" ></i>';
		}
	}

	// Add 'https' icon to Domains as required.
	$pfb_https = '';
	if ($fields[0] == 'DNSBL-HTTPS') {
		$pfb_https = "&nbsp;<i class=\"fa-solid fa-key icon-pointer\" title=\"" . pfb_text_html('reports.icon.https') . "\"></i>";
	}

	// Threat Lookup Icon
	$alert_dom = '';
	if ($fields[6] != 'Unknown') {
		$alert_dom = '<a class="fa-solid fa-info icon-pointer" title="' . pfb_text_html('reports.icon.lookup') . '" target="_blank" rel="noopener noreferrer" ' .
				'href="/pfblockerng/pfblockerng_threats.php?domain=' . rawurlencode($qdomain) . '"></a>';
	}

	$dup_cnt = '';
	if ($dup['DNSBL'] != 0) {
		$dup_cnt = "<span title=\"" . pfb_text_html('reports.row.duplicates', [], ['count' => $dup['DNSBL']]) . "\"> [{$dup['DNSBL']}]</span>";
		$dup['DNSBL'] = 0;
	}

	// Upstream blocks have no local feed entry: hide the lock/whitelist/exclusion
	// action icons (they all target a local-feed domain; they are no-op or confusing
	// for an upstream block). The threat-lookup $alert_dom icon is kept as-is.
	if ($isUpstream) {
		$unlock_dom = '&nbsp;&nbsp;&nbsp;';
		$supp_dom   = '';
		$ex_dom     = '';
	}
	$alert_dom .= '&nbsp;' . pfb_simulator_link($fields[2], $fields[3], array('time' => $fields[1], 'qtype' => $fields[10] ?? ''));

	if ($mode != 'Unified') {
		print ("<tr>
			<td>{$pfbalertdnsbl[99]}{$dup_cnt}</td>
			<td>{$pfbalertdnsbl[2]}</td>
			<td>{$pfbalertdnsbl[7]}<br /><small>{$pfbalertdnsbl[17]}</small></td>
			<td style=\"white-space: nowrap;\">{$unlock_dom}&nbsp;{$alert_dom}&nbsp;{$supp_dom}{$ex_dom}</td>
			<td>{$pfbalertdnsbl[8]}<small>&emsp;[ {$pfbalertdnsbl[20]} ]</small> {$pfb_https}{$pfb_python}
				<br /><small>{$pfbalertdnsbl[19]}</small></td>
			<td title=\"{$f_g_title}\">{$feed_group_cell}</td>
			<td>{$transport_display}</td>
			<td>{$listener_ip_display}</td>
			<td>{$listener_interface_display}</td>
			</tr>");
	}
	else {
		// foreign key: system/webgui/webguicss is a pfSense core key, not in registry
		if ($isUpstream) {
			$bg = $pfb_webgui_dark ? $pfb['uniupstream2'] : $pfb['uniupstream'];
		} else {
			$bg = $pfb_webgui_dark ? $pfb['unidnsbl2'] : $pfb['unidnsbl'];
		}
		if ($bg == 'none') {
			$bg = '';
		}
		$tr_title = $isUpstream ? pfb_text_html('reports.event.upstream') : pfb_text_html('reports.event.dnsbl');

		print ("<tr title=\"{$tr_title}\" style=\"background-color:{$bg}\">
			<td style=\"white-space: nowrap;\">{$pfbalertdnsbl[99]}{$dup_cnt}</td>
			<td></td>
			<td>{$pfbalertdnsbl[7]}<br /><small>{$pfbalertdnsbl[17]}</small></td>
			<td style=\"white-space: nowrap;\"><small>{$pfbalertdnsbl[20]}</small> {$pfb_https}{$pfb_python}
				<br /><small>{$pfbalertdnsbl[19]}</small></td>
			<td>{$pfbalertdnsbl[2]}</td>
			<td style=\"white-space: nowrap;\">{$unlock_dom}&nbsp;{$alert_dom}&nbsp;{$supp_dom}{$ex_dom}</td>
			<td>{$pfbalertdnsbl[8]}</td>
			<td title=\"{$f_g_title}\">{$feed_group_cell}</td>
			<td></td>
			<td>{$transport_display}</td>
			<td>{$listener_ip_display}</td>
			<td>{$listener_interface_display}</td>
			</tr>");
	}
	return FALSE;
}


// Function to convert dns_reply.log -> Reports Tab
function convert_dns_reply_log($mode, $fields) {
	global $pfb, $pfb_webgui_dark, $local_hosts, $filterfieldsarray, $clists, $counter, $pfbentries, $skipcount, $dnsfilterlimit, $dnsfilterlimitentries;

	if ($dnsfilterlimit) {
		return TRUE;
	}
	if (count($fields) < 10) {
		return FALSE;
	}
	$transport = pfb_dns_transport($fields[10] ?? NULL);
	$transport_display = $transport === 'Unknown' ? '—' : $transport;
	list($listener_ip, $listener_interface) = pfb_report_listener($fields[11] ?? NULL, $fields[12] ?? NULL);
	$listener_ip_display = pfb_hsc($listener_ip);
	$listener_interface_display = pfb_hsc($listener_interface);
	$said = array_slice($fields, 13);
	$policy_note = pfb_policy_log_note($said) . pfb_allowed_log_note($said);

	$pfbalertreply		= array();
	$pfbalertreply[81]	= $fields[2];	// DNS Reply Type
	$pfbalertreply[82]	= $fields[3];	// DNS Reply Orig Type 
	$pfbalertreply[83]	= $fields[4];	// DNS Reply Final Type 
	$pfbalertreply[84]	= $fields[5];	// DNS Reply TTL 
	$pfbalertreply[85]	= $fields[6];	// DNS Reply Domain
	$pfbalertreply[86]	= $fields[7];	// DNS Reply SRC IP
	$pfbalertreply[87]	= $fields[8];	// DNS Reply DST IP
	$pfbalertreply[88]	= $fields[9];	// DNS Reply GeoIP
	$pfbalertreply[89]	= $fields[1];   // DNS Reply Timestamp
	$pfbalertreply[90]	= $transport_display;
	$pfbalertreply[91]	= $listener_ip;
	$pfbalertreply[92]	= $listener_interface;

	// If alerts filtering is selected, process filters as required.
	if ($pfb['filterlogentries']) {
		if (empty($filterfieldsarray[2])) {
			return TRUE;
		}
		if (!pfb_match_filter_field($pfbalertreply, $filterfieldsarray[2])) {
			return FALSE;
		}
		if ($dnsfilterlimitentries != 0 && $counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : 'DNS'] >= $dnsfilterlimitentries) {
			$dnsfilterlimit = TRUE;
			return TRUE;
		}
	} else {
		if ($counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : 'DNS'] >= $pfbentries) {
			$dnsfilterlimit = TRUE;
			return TRUE;
		}
	}
	$counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : 'DNS']++;

	$hostname = $local_hosts[$fields[7]] ?? '';
	$title_hostname = '';
	if (!empty($hostname) && mb_strlen($hostname, 'UTF-8') >= 25) {
		$title_hostname = pfb_hsc($hostname);
		$hostname	= pfb_hsc(pfb_truncate($hostname, 24)) . "<small>...</small>";
	} else {
		$hostname	= pfb_hsc($hostname);
	}

	// Python_control command
	if (strpos($fields[6], 'python_control') !== FALSE) {
		$cc_color = 'blue';
		if (strpos($fields[8], 'not authorized') !== FALSE) {
			$cc_color = 'red';
		}
		$icons = "<i class=\"fa-solid fa-cog\" title=\"" . pfb_text_html('reports.icon.control') . "\" style=\"color: {$cc_color}\"></i>";
	}

	// Determine Whitelist type
	else {

		// dnsbl_whitelist_type() reads keys 5, 7 and 8 too, which a DNS reply row does not have (issue #1777), and at 14 the row's Group Policy: none for one that
		// is gone or has Bypass All, so that the row keeps Baseline's trash
		$policy = $fields[13] ?? '';
		$dns_fields = array ('2' => $fields[6], '5' => '', '6' => 'Unknown', '7' => '', '8' => '', '14' => isset(pfb_policy_group_takers()[$policy]) ? $policy : '');
		list($supp_dom) = dnsbl_whitelist_type($dns_fields, $clists, FALSE, FALSE);	// no TLD Exclusion: the row does not say whether something that reads that list was involved (issue #6619)

		// Threat Lookup Icon
		$icons = '<a class="fa-solid fa-info icon-pointer" title="' . pfb_text_html('reports.icon.lookup') . '" target="_blank" rel="noopener noreferrer" ' .
				'href="/pfblockerng/pfblockerng_threats.php?domain=' . rawurlencode($fields[6]) . '"></a>';

		if (!empty($supp_dom)) {
			$icons .= "&nbsp;{$supp_dom}";
		}

		// Default - Add to Blacklist
		else {
			$h_f6 = pfb_hsc($fields[6]);
			$icons .= '&nbsp;<i class="fa-solid fa-plus icon-pointer" id="DNSBLWT|' . 'dnsbl_add|'
				. pfb_alerts_id_token($fields[6]) . '" title="'
				. pfb_text_html('reports.icon.dnsbl_add', [], ['domain' => $h_f6]) . '"></i>';
		}

		$icons .= '&nbsp;' . pfb_simulator_link($fields[6], $fields[7], array('time' => $fields[1], 'qtype' => $fields[3]));
	}

	// Timestamp / Type / Orig Type / Final Type / SRC IP / GeoIP printed verbatim
	$fields[1]	= pfb_hsc($fields[1]);
	$fields[2]	= pfb_hsc($fields[2]);
	$fields[3]	= pfb_hsc($fields[3]);
	$fields[4]	= pfb_hsc($fields[4]);
	$fields[7]	= pfb_hsc($fields[7]);
	$fields[9]	= pfb_hsc($fields[9]);

	// Truncate long TTLs
	$pfb_title5 = '';
	if (mb_strlen($fields[5], 'UTF-8') >= 6) {
		$pfb_title5	= pfb_hsc($fields[5]);
		$fields[5]	= pfb_hsc(pfb_truncate($fields[5], 5)) . "<small>...</small>";
	} else {
		$fields[5]	= pfb_hsc($fields[5]);
	}

	// Truncate long Domain names
	$pfb_title6 = '';
	if (mb_strlen($fields[6], 'UTF-8') >= ($mode != 'Unified' ? 45 : 30)) {
		$pfb_title6	= pfb_hsc($fields[6]);
		$fields[6]	= pfb_hsc(pfb_truncate($fields[6], ($mode != 'Unified' ? 44 : 29))) . "<small>...</small>";
	} else {
		$fields[6]	= pfb_hsc($fields[6]);
	}

	// Truncate long Resolved names
	$pfb_title8 = '';
	if (mb_strlen($fields[8], 'UTF-8') >= 17) {
		$pfb_title8	= pfb_hsc($fields[8]);
		$fields[8]	= pfb_hsc(pfb_truncate($fields[8], 16)) . "<small>...</small>";
	} else {
		$fields[8]	= pfb_hsc($fields[8]);
	}

	if ($mode != 'Unified') {
		print ("<tr>
			<td>{$fields[1]}</td>
			<td title=\"{$title_hostname}\">{$fields[7]}<br /><small>{$hostname}</small></td>
			<td style=\"text-align: center\">{$fields[2]}</td>
			<td style=\"text-align: center\">{$fields[3]}</td>
			<td style=\"text-align: center\">{$fields[4]}</td>
			<td style=\"white-space: nowrap;\">{$icons}</td>
			<td title=\"{$pfb_title6}\">{$fields[6]}{$policy_note}</td>
			<td title=\"{$pfb_title5}\">{$fields[5]}</td>
			<td title=\"{$pfb_title8}\">{$fields[8]}</td>
			<td>{$fields[9]}</td>
			<td>{$transport_display}</td>
			<td>{$listener_ip_display}</td>
			<td>{$listener_interface_display}</td>
			</tr>");
	}
	else {
		$style_bg = '';
		$title = pfb_text_html('reports.event.dns_reply');
		if ($fields[2] == 'resolver') {
			// foreign key: system/webgui/webguicss is a pfSense core key, not in registry
			$bg = $pfb_webgui_dark ? $pfb['unireply2'] : $pfb['unireply'];
			if ($bg != 'none') {
				$style_bg = "style=\"background-color:{$bg}\"";
			}
			$title = pfb_text_html('reports.event.dns_reply_resolver');
		}

		print ("<tr title=\"{$title}\" {$style_bg}>
			<td style=\"white-space: nowrap;\">{$fields[1]}</td>
			<td></td>
			<td title=\"{$title_hostname}\">{$fields[7]}<br /><small>{$hostname}</small></td>
			<td>{$fields[2]}<br /><small>{$fields[3]} | {$fields[4]}</small></td>
			<td title=\"{$pfb_title5}\"><small>{$fields[5]}</small></td>
			<td style=\"text-align: center; white-space: nowrap;\">{$icons}</td>
			<td title=\"{$pfb_title6}\">{$fields[6]}{$policy_note}</td>
			<td title=\"{$pfb_title8}\">{$fields[8]}</td>
			<td>{$fields[9]}</td>
			<td>{$transport_display}</td>
			<td>{$listener_ip_display}</td>
			<td>{$listener_interface_display}</td>
			</tr>");
	}
	return FALSE;
}


/**
 * Build the inner HTML for the IP alert Feed/Match cell.
 *
 * When both the feed name and matched IP/CIDR were re-evaluated (both $feed_new
 * and $match_new are non-empty), groups the output by record: the struck
 * previous pair first, then the current pair. When only one field changed the
 * per-field layout is preserved, matching today's existing behaviour.
 *
 * All four parameters must already be HTML-escaped by the caller; $feed_new and
 * $match_new must be empty strings when the corresponding field did not change.
 */
function pfb_ip_feed_match_cell(string $feed, string $feed_new, string $match, string $match_new): string {
	if ($feed_new !== '' && $match_new !== '') {
		// Both changed — group by record: struck previous pair, then current pair.
		return "<s>{$feed}</s><br /><small><s>{$match}</s></small><br />{$feed_new}<br /><small>{$match_new}</small>";
	}
	elseif ($feed_new !== '') {
		// Only feed changed — per-field layout.
		return "<s>{$feed}</s><br />{$feed_new}<br /><small>{$match}</small>";
	}
	elseif ($match_new !== '') {
		// Only match changed — per-field layout.
		return "{$feed}<br /><small><s>{$match}</s><br />{$match_new}</small>";
	}
	// Neither changed.
	return "{$feed}<br /><small>{$match}</small>";
}


/**
 * Build the inner HTML for the DNSBL alert Feed/Group cell.
 *
 * Sibling of pfb_ip_feed_match_cell() for the DNSBL views. When a domain was
 * previously blocked by a different feed AND a different group (both $prev_feed
 * and $prev_group are non-empty), groups the output by record: the struck
 * previous pair first, then the current pair. When only one of the two has a
 * previous value the per-field layout is preserved, matching today's behaviour.
 *
 * All four parameters must already be HTML-escaped by the caller; $prev_feed and
 * $prev_group are empty strings when there is no previous value for that field.
 */
function pfb_dnsbl_feed_group_cell(string $prev_feed, string $cur_feed, string $prev_group, string $cur_group): string {
	if ($prev_feed !== '' && $prev_group !== '') {
		// Both changed — group by record: struck previous pair, then current pair.
		return "<s>{$prev_feed}</s><br /><small><s>{$prev_group}</s></small><br />{$cur_feed}<br /><small>{$cur_group}</small>";
	}
	elseif ($prev_feed !== '') {
		// Only the feed changed — per-field layout.
		return "<s>{$prev_feed}</s><br />{$cur_feed}<br /><small>{$cur_group}</small>";
	}
	elseif ($prev_group !== '') {
		// Only the group changed — per-field layout.
		return "{$cur_feed}<br /><small><s>{$prev_group}</s><br />{$cur_group}</small>";
	}
	// No previous value.
	return "{$cur_feed}<br /><small>{$cur_group}</small>";
}

/**
 * Render the Permit-Whitelist trash-can icon markup when $host is covered by
 * one of the given ipwhitelist alias lists, else return NULL.
 *
 * Shared by both Alerts icon call sites that need this lookup (issue #798):
 * the Exempt-icon gate's whitelist sub-path, and the standalone IP
 * Whitelist Icon fallback. The NULL return also replaces the old $pfb_found
 * flag as the caller's "not found" signal -- $pfb_found was left undefined
 * (PHP 8 E_WARNING on read) whenever $wlists was empty.
 */
function pfb_whitelist_trash_icon(array $wlists, string $host, int $vtype, string $h_eval_ip): ?string {
	if (empty($wlists)) {
		return NULL;
	}

	foreach ($wlists as $atype => $permit_list) {
		if (!isset($permit_list['data'][$host])) {
			continue;
		}

		$w_line = rtrim($permit_list['data'][$host], "\x00..\x1F");
		$supp_ip_txt = pfb_text_html('reports.note') . '&emsp;' . pfb_text_html('reports.ip.permitted', [], ['version' => (string) $vtype]) . "\n\n"
				. pfb_text_html('reports.fact.permitted_ip') . '&emsp;[ ' . pfb_hsc($w_line) . " ]\n"
				. pfb_text_html('reports.fact.evaluated_ip') . "&emsp;[ {$h_eval_ip} ]\n"
				. pfb_text_html('reports.fact.ip_alias') . '&emsp;[ ' . pfb_hsc($atype) . " ]\n\n"

				. pfb_text_html('reports.ip.permitted.remove');

		return '<i class="fa-solid fa-trash-can no-confirm icon-pointer" id="DNSBLWT|' . 'delete_ipwhitelist|' . pfb_alerts_id_token($host)
				. '|' . pfb_alerts_id_token($atype) . '" title="' . $supp_ip_txt . '"></i>';
	}

	return NULL;
}


/**
 * The HTML that says Reputation blocked $network, a /24 or '' for none, for a row of $feed (issue #5134). A packet that a rule of the
 * administrator's on that table passed or matched was not blocked.
 */
function pfb_ip_reputation_marker(string $network, string $feed, string $rtype): string {
	if ($network === '') {
		return '';
	}
	if ($feed === PFB_REPUTATION_FEED) {
		$text	= $rtype === 'Block' ? pfb_text_html('reports.reputation.blocked') : pfb_text_html('reports.reputation.listed');
		$title	= pfb_text_html('reports.reputation.blocked.title');
	} else {
		$text	= $rtype === 'Block' ? pfb_text_html('reports.reputation.blocked_with_feed', [], ['network' => pfb_hsc($network)])
		    : pfb_text_html('reports.reputation.listed_with_feed', [], ['network' => pfb_hsc($network)]);
		$title	= pfb_text_html('reports.reputation.blocked_with_feed.title');
	}
	return "<span title=\"{$title}\">{$text}</span>";
}


// Function to convert IP Logs (ip_block, ip_permit and ip_match).log -> Reports Tab
function convert_ip_log($mode, $fields, $p_query_port, $rtype) {
	global $pfb, $pfb_webgui_dark, $continents, $filterfieldsarray, $clists, $ip_unlock, $counter, $pfbentries, $skipcount, $dup, $ipfilterlimit, $ipfilterlimitentries;

	if ($ipfilterlimit) {
		return array(TRUE, '');
	}

	// issue #1369 (ADR-38 Amendment 3): only the current 23-field feature-row /
	// 24-field Unified-row schema (one more with a /24 of Reputation, issue #5134)
	// is supported on the read path -- no back-compat
	// for log entries (owner decision). ANY other field count, including every
	// pre-upgrade legacy row still on disk, is skipped here silently (no PHP
	// warnings/notices) BEFORE the timestamp shift below or any indexed field
	// access -- see pfb_ip_log_row_schema_ok() (pfblockerng_extra.inc).
	if (!pfb_ip_log_row_schema_ok($fields, $mode)) {
		return array(FALSE, '');
	}

	$alert_ip = '';
	$src_icons = $dst_icons = $feed_new = $eval_new = $alias_new = '';

	// Reorder timestamp field for Filter fields functionality
	$fields[99] = array_shift($fields);

	/* Fields Reference

		(Removed and re-ordered)
		[0]	=> [99] = Date/TimestamP
		[18]	 	= Duplicate ID indicator / Count

		(Final $fields array reference)
		[0]	= Rulenum
		[1]	= Real Interface
		[2]	= Friendly Interface name
		[3]	= Action
		[4]	= Version
		[5]	= Protocol ID
		[6]	= Protocol
		[7]	= SRC IP
		[8]	= DST IP
		[9]	= SRC Port
		[10]	= DST Port
		[11]	= Direction
		[12]	= GeoIP code
		[13]	= IP Alias Name
		[14]	= IP evaluated
		[15]	= Feed Name
		[16]	= resolved hostname
		[17]	= Client Hostname
		[18]	= ASN
		[19]	= ASN Domain	(issue #1369)
		[20]	= ASN Name	(issue #1369)
		[21]	= the /24 that Reputation blocked, on such rows only	(issue #5134)	*/

	// If alerts filtering is selected, process filters as required.
	if ($pfb['filterlogentries']) {
		if (empty($filterfieldsarray[0])) {
			return array(TRUE, '');
		}
		if (!pfb_match_filter_field($fields, $filterfieldsarray[0])) {
			$dup[$mode == 'Unified' ? 'Unified' && !$pfb['filterlogentries'] : $rtype] = 0;
			return array(FALSE, '');
		}
		if ($ipfilterlimitentries != 0 && $counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : $rtype] >= $ipfilterlimitentries) {
			$ipfilterlimit = TRUE;
			return array(TRUE, '');
		}
	}
	else {
		if ($counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : $rtype] >= $pfbentries) {
			$ipfilterlimit = TRUE;
			return array(TRUE, '');
		}
	}
	$counter[$mode == 'Unified' && !$pfb['filterlogentries'] ? 'Unified' : $rtype]++;

	// Cleanup port output
	if ($fields[6] == 'ICMP' || $fields[6] == 'ICMPV6') {
		$srcport = '';
		$dstport = '';
	} else {
		$srcport = ":" . pfb_hsc($fields[9]);
		$dstport = ":" . pfb_hsc($fields[10]);
	}

	// IPv4 or IPv6 event
	$vtype = 6;
	if ($fields[4] == 4) {
		$vtype = 4;
	}

	$attribution = pfb_ip_render_attribution($fields);
	$host = $attribution['host'];
	$hostname = $attribution['hostname'];
	$pfb_geoip = $attribution['pfb_geoip'];
	$fields[15] = $attribution['field15'];
	$feed_new = $attribution['feed_new'];
	$eval_new = $attribution['eval_new'];
	$alias_new = $attribution['alias_new'];
	$pfb_matchtitle = $attribution['pfb_matchtitle'];
	// A drop by the CrowdSec bouncer's rule (#4164): its decisions live on the CrowdSec engine and its rules come before every
	// pfB rule, so pfBlockerNG's exempt, unlock and whitelist actions do not apply
	$crowdsec = in_array($fields[13], PFB_CROWDSEC_TABLES, TRUE);
	// Nor to a connection that pfB-ZTA logged (issue #5744), which no list holds either
	$of_a_list = pfb_ip_row_of_a_list($fields);

	// HTML-encode the resolved/DHCP hostnames before they are printed as cell text.
	$hostname['src'] = pfb_hsc($hostname['src']);
	$hostname['dst'] = pfb_hsc($hostname['dst']);

	// ASN - Add to GeoIP column. issue #1369 (ADR-38 Amendment 3): the ASN
	// number renders directly from its own plain CSV column ([18]); the
	// tooltip is built from the separate ASN Domain/Name columns ([19]/[20])
	// -- no more pipe-blob explode()/label-stripping.
	if ($pfb['asn_reporting'] != 'disabled' && !empty($fields[18]) && $fields[18] != 'Unknown' && $fields[18] != 'null') {
		$asn_domain = $fields[19] ?? '';
		$asn_name   = $fields[20] ?? '';
		$asn_title  = pfb_text('reports.row.asn', ['domain' => $asn_domain, 'name' => $asn_name]);
		$fields[18] = "<span title=\"" . pfb_hsc($asn_title) . "\">" . pfb_hsc($fields[18]) . "</span>";
	}
	else {
		$fields[18] = '';
	}

	$table = $fields[13];
	if (!empty($alias_new)) {
		$table = $alias_new;
	}

	$eval_ip = $fields[14];
	if (!empty($eval_new)) {
		$eval_ip = $eval_new;
	}

	// The list that holds the IP is a Custom Source: no Unlock covers its entries, and an Exempt group covers them only when the
	// source has a domain name, which the row does not tell (issues #4718 and #5516).
	// Core says it of a /24 of Reputation, which can be in that list while the row names another feed (issue #5134).
	$custom_list = $attribution['custom'] ?? in_array(!empty($feed_new) ? $feed_new : $fields[15], pfb_custom_source_lists("ipv{$vtype}"), TRUE);

	// HTML-encoded copies of the IP/alias tokens that get folded into the icon
	// id/title/href markup below (the raw values stay for lookup paths).
	$h_host		= pfb_hsc($host);
	$h_eval_ip	= pfb_hsc($eval_ip);
	$h_table	= pfb_hsc($table);

	$alert_ip = '<a class="fa-solid fa-info icon-pointer" target="_blank" rel="noopener noreferrer" href="/pfblockerng/pfblockerng_threats.php?host=' .
			$h_host . '" title="' . pfb_text_html('reports.icon.lookup_ip', [], ['ip' => $h_host]) . '"></a>';

	// Exempt Icon -- any family, any mask (ADR-53 follow-up, issue #422).
	// GeoIP rows stay excluded (maintainer constraint). A Custom Source row offers
	// only to remove the IP from a list that already holds it (issue #4718).
	$supp_ip = $unlock_ip = '&nbsp;&nbsp;&nbsp;';
	if ($crowdsec) {
		$supp_ip = '<a class="fa-solid fa-shield-halved icon-pointer" target="_blank" rel="noopener noreferrer" href="'
				. PFB_CROWDSEC_STATUS_PAGE . '?lookup=' . $h_host . '" title="' . pfb_text_html('reports.icon.crowdsec', [], ['ip' => $h_host]) . '"></a>';
	}
	elseif ($of_a_list && $rtype == 'Block' && !$pfb_geoip) {

		$exempt_entry = pfb_exempt_entry($host, $clists['ipexempt' . $vtype] ?? array());

		// Host is not in any Exempt group
		if ($exempt_entry === NULL) {

			// Check if host is in a Permit Whitelist Alias
			$supp_ip_wl = pfb_whitelist_trash_icon($clists['ipwhitelist' . $vtype], $host, $vtype, $h_eval_ip);

			// Host found in a Permit Whitelist Alias
			if ($supp_ip_wl !== NULL) {
				$supp_ip = $supp_ip_wl;
			}

			// Add Exempt/Whitelist Icon
			if ($supp_ip_wl === NULL && !$custom_list) {
				$permit_option = pfb_alerts_permit_option_suffix($clists['ipwhitelist' . $vtype] ?? NULL);

				$supp_ip_txt  = pfb_text_html('reports.note') . '&emsp;' . pfb_text_html('reports.ip.blocked', [], ['version' => (string) $vtype]) . "\n\n"
						. pfb_text_html('reports.fact.blocked_ip') . "&emsp;&emsp;[ {$h_host} ]\n"
						. pfb_text_html('reports.fact.evaluated_ip') . "&emsp;&nbsp;[ {$h_eval_ip} ]\n\n"
						. pfb_text_html('reports.fact.ip_alias') . "&emsp;[ {$h_table} ]\n"
						. pfb_text_html('reports.fact.ip_feed') . '&emsp;&nbsp;[ '
						. pfb_hsc(!empty($feed_new) ? $feed_new : $fields[15]) . " ]\n\n"

						. pfb_text_html('reports.whitelist.options') . "\n\n"
						. pfb_text_html('reports.ip.option.exempt') . "\n\n"
						. pfb_text_html('reports.ip.option.permit') . "\n\n"
						. '&emsp;' . pfb_text_html('reports.ip.default_whitelist') . "\n"
						. '&emsp;' . pfb_text_html('reports.ip.reload') . "\n\n"
						. pfb_text_html('reports.confirm.ok');

				$supp_ip = '<i class="fa-solid fa-plus icon-pointer" id="PFBIPSUP|' . 'add|' . pfb_alerts_id_token($host)
						. '|' . pfb_alerts_id_token($table) . $permit_option
						. '" title="' . $supp_ip_txt . '"></i>';
			}
		}
		else {
			$supp_ip_txt = pfb_text_html('reports.note') . '&emsp;' . pfb_text_html('reports.exempt.listed', [], ['version' => (string) $vtype]) . "\n\n"
					. pfb_text_html('reports.fact.exempt_ip') . '&emsp;[ ' . pfb_hsc($exempt_entry[1]) . " ]\n"
					. pfb_text_html('reports.fact.evaluated_ip') . "&emsp;[ {$h_eval_ip} ]\n\n"

					. pfb_text_html('reports.exempt.remove');

			$supp_ip = '<i class="fa-solid fa-trash-can no-confirm icon-pointer" id="DNSBLWT|' . 'delete_ip|' . pfb_alerts_id_token($host)
					. '|' . pfb_alerts_id_token($table) . '" title="' . $supp_ip_txt . '"></i>&emsp;';
		}
	}

	// Unlock/Lock Icon -- ADR-53 parity (#1412): same eligibility as the
	// Exempt icon above (any family, any mask), and the
	// SAME exact-host token the Exempt "+" posts ($host), never the
	// possibly-CIDR $eval_ip a feed match can report; $ip_unlock is keyed by
	// that same exact host (Core holds each unlock under the posted host,
	// issue #1508). An unlock covers every Deny table and its own (issue
	// #4716): a host unlocked from another Native table alone still shows the
	// Unlock icon here. A Custom Source row has none (issue #4718).
	if ($rtype == 'Block' && !$pfb_geoip && $of_a_list && !$custom_list) {
		$tnote = "\n\n" . pfb_text_html('reports.note') . "\n"
			. '&emsp;&emsp;&#8226; ' . pfb_text_html('reports.unlock.note.ip') . "\n"
			. '&emsp;&emsp;&#8226; ' . pfb_text_html('reports.unlock.note.ip_covers') . "\n"
			. '&emsp;&emsp;&#8226; ' . pfb_text_html('reports.unlock.note.ip_details');

		if (!in_array($table, $ip_unlock[$host] ?? [], TRUE)) {
			$unlock_ip = '<i class="fa-solid fa-lock text-danger" id="IPULCK|' . pfb_alerts_id_token($host) . '|' . pfb_alerts_id_token($table)
					. '" title="' . pfb_text_html('reports.icon.unlock_ip', [], ['ip' => $h_host, 'table' => $h_table])
					. $tnote . '" ></i>';
		} else {
			$unlock_ip = '<i class="fa-solid fa-unlock text-primary" id="IPLCK|' . pfb_alerts_id_token($host) . '|' . pfb_alerts_id_token($table)
					. '" title="' . pfb_text_html('reports.icon.relock_ip', [], ['ip' => $h_host])
					. $tnote . '" ></i>';
		}
	}

	// IP Whitelist Icon -- a block by a list of the GeoIP tab, which no Exempt group opens: a Permit alias alone helps
	if ($of_a_list && $rtype == 'Block' && $pfb_geoip) {
		if ($clists['ipwhitelist' . $vtype]) {

			$supp_ip_wl = pfb_whitelist_trash_icon($clists['ipwhitelist' . $vtype], $host, $vtype, $h_eval_ip);

			if ($supp_ip_wl !== NULL) {
				$supp_ip = $supp_ip_wl;
			}
			else {
				$supp_ip_txt  = pfb_text_html('reports.note') . '&emsp;' . pfb_text_html('reports.ip.blocked', [], ['version' => (string) $vtype]) . "\n\n"
						. pfb_text_html('reports.fact.blocked_ip') . "&emsp;&emsp;[ {$h_host} ]\n"
						. pfb_text_html('reports.fact.evaluated_ip') . "&emsp;&nbsp;[ {$h_eval_ip} ]\n\n"
						. pfb_text_html('reports.fact.ip_alias') . "&emsp;[ {$h_table} ]\n"
						. pfb_text_html('reports.fact.ip_feed') . '&emsp;&nbsp;[ '
						. pfb_hsc(!empty($feed_new) ? $feed_new : $fields[15]) . " ]\n\n"

						. pfb_text_html('reports.ip.whitelist.details') . "\n\n"
						. '&#8226; ' . pfb_text_html('reports.ip.whitelist.add') . "\n\n"
						. '&emsp;' . pfb_text_html('reports.ip.default_whitelist') . "\n"
						. '&emsp;' . pfb_text_html('reports.ip.reload') . "\n\n"
						. '&#8226; ' . pfb_text_html('reports.ip.whitelist.order') . "\n\n"
						. pfb_text_html('reports.confirm.ok');

				$supp_ip = '<i class="fa-solid fa-plus-circle icon-pointer" id="PFBIPWHITE|' . pfb_alerts_id_token($host)
						. pfb_alerts_permit_option_suffix($clists['ipwhitelist' . $vtype] ?? NULL)
						. '" title="' . $supp_ip_txt . '"></i>';
			}
		}
	}

	// Remove Exempt Icon for 'Not Listed' events
	if ($attribution['unlisted']) {
		$supp_ip = '';
	}

	// Threat port lookup
	$query_port = '';
	if ($p_query_port != $fields[10]) {
		$h_dstport_q = pfb_hsc($fields[10]);
		$query_port = '<a class="fa-solid fa-search icon-pointer" target="_blank" rel="noopener noreferrer" '
				. 'href="/pfblockerng/pfblockerng_threats.php?port=' . $h_dstport_q
				. '" title="' . pfb_text_html('reports.icon.lookup_port', [], ['port' => $h_dstport_q]) . '"></a>';
	}

	// Inbound event
	$src_icons = $dst_icons = '&emsp;&emsp;&emsp;';
	if ($fields[11] == 'in') {
		if ($rtype == 'Block') {
			$src_icons	= "{$unlock_ip}&nbsp;{$alert_ip}&nbsp;{$supp_ip}";
		} elseif ($rtype == 'Match') {
			$src_icons	= "{$alert_ip}&nbsp;";
		}
	}

	// Outbound event
	else {
		if ($rtype == 'Block') {
			$dst_icons	= "{$unlock_ip}&nbsp;{$alert_ip}&nbsp;{$supp_ip}";
		} elseif ($rtype == 'Match') {
			$dst_icons	= "{$alert_ip}";
		}
	}
	$sim_icon = '&nbsp;' . pfb_simulator_link($fields[8], $fields[7], array('time' => $fields[99], 'direction' => $fields[11], 'proto' => $fields[6], 'port' => $fields[10], 'interface' => $fields[1],
		'detail' => $fields[9]));
	if ($fields[11] == 'in') {
		$src_icons .= $sim_icon;
	} else {
		$dst_icons .= $sim_icon;
	}

	// Add []'s to IPv6 addresses and add a zero-width space as soft-break opportunity after each colon if we have an IPv6 address (from Snort)
	if ($fields[4] == 6) {
		$fields[97] = '[' . str_replace(':', ':&#8203;', pfb_hsc($fields[7])) . ']';
		$fields[98] = '[' . str_replace(':', ':&#8203;', pfb_hsc($fields[8])) . ']';
	}
	else {
		$fields[97] = pfb_hsc($fields[7]);
		$fields[98] = pfb_hsc($fields[8]);
	}

	if (mb_strlen($fields[15], 'UTF-8') >= 17) {
		if (!empty($pfb_matchtitle)) {
			$pfb_matchtitle .= '&#013;';
		}
		$pfb_matchtitle .= pfb_text_html('reports.feed.name', [], ['feed' => pfb_hsc($fields[15])]);
		$fields[15]	= pfb_hsc(pfb_truncate($fields[15], 16)) . "<small>...</small>";
	} else {
		$fields[15]	= pfb_hsc($fields[15]);
	}
	if (mb_strlen($feed_new, 'UTF-8') >= 17) {
		if (!empty($pfb_matchtitle)) {
			$pfb_matchtitle .= '&#013;';
		}
		$pfb_matchtitle .= pfb_text_html('reports.feed.new', [], ['feed' => pfb_hsc($feed_new)]);
		$feed_new	= pfb_hsc(pfb_truncate($feed_new, 16)) . "<small>...</small>";
	} else {
		$feed_new	= pfb_hsc($feed_new);
	}

	$fields[14]		= pfb_hsc($fields[14]);
	$h_eval_new		= pfb_hsc($eval_new);
	// What Reputation did (issue #5134): in the logged feed and entry, and in the ones of now
	$rep_then		= pfb_ip_reputation_marker($attribution['reputation'], $fields[15], $rtype);
	$rep_now		= pfb_ip_reputation_marker($attribution['reputation_new'], $feed_new !== '' ? $feed_new : $fields[15], $rtype);
	if ($fields[15] === PFB_REPUTATION_FEED && $rep_then !== '') {
		$fields[15]	= $rep_then;
	} elseif ($feed_new !== '' || $rep_then === $rep_now) {
		$fields[14]	.= $rep_then === '' ? '' : "<br />{$rep_then}";
	} else {
		$fields[14]	.= '<br />' . ($rep_then === '' ? $rep_now : "<s>{$rep_then}</s>");
	}
	if ($feed_new === PFB_REPUTATION_FEED) {
		$feed_new	= $rep_now;
	} elseif ($feed_new !== '' && $rep_now !== '') {
		$h_eval_new	.= "<br />{$rep_now}";
	}
	$feed_match_cell	= pfb_ip_feed_match_cell($fields[15], $feed_new, $fields[14], $h_eval_new);

	// Interface / Protocol / GeoIP code / Timestamp printed verbatim
	$fields[2]	= pfb_hsc($fields[2]);
	$fields[6]	= pfb_hsc($fields[6]);
	$fields[12]	= pfb_hsc($fields[12]);
	$fields[99]	= pfb_hsc($fields[99]);

	$h_rule_alias	= pfb_hsc($fields[13]);
	$h_rule_num	= pfb_hsc($fields[0]);
	if (!empty($alias_new)) {
		$rule = "<s>{$h_rule_alias}</s><br />" . pfb_hsc($alias_new) . "<br /><small>({$h_rule_num})</small>";
	} else {
		$rule = "{$h_rule_alias}<br /><small>({$h_rule_num})</small>";
	}
	// The CrowdSec bouncer's rule its tracker identifies (#4164), named in a tooltip
	if ($crowdsec && ($rule_name = pfb_crowdsec_rule_name((int) $fields[0])) !== NULL) {
		$rule = '<span title="' . pfb_hsc($rule_name) . "\">{$rule}</span>";
	}

	$dup_cnt = '';
	if ($dup[$rtype] != 0) {
		$dup_cnt = "<span title=\"" . pfb_text_html('reports.row.duplicates', [], ['count' => $dup[$rtype]]) . "\"> [{$dup[$rtype]}]</span>";
		$dup[$rtype] = 0;
	}

	if ($mode != 'Unified') {
		print ("<tr>
			<td>{$fields[99]}{$dup_cnt}</td>
			<td>{$fields[2]}</td>
			<td>{$rule}</td>
			<td>{$fields[6]}</td>
			<td>{$src_icons}</td>
			<td>{$fields[97]}{$srcport}<br /><small>{$hostname['src']}</small></td>
			<td>{$dst_icons}</td>
			<td>{$fields[98]}{$dstport}&emsp;{$query_port}<br /><small>{$hostname['dst']}</small></td>
			<td>{$fields[12]}<br />{$fields[18]}</td>
			<td title=\"{$pfb_matchtitle}\">{$feed_match_cell}</td>
			</tr>");
	}
	else {
		// foreign key: system/webgui/webguicss is a pfSense core key, not in registry
		switch($rtype) {
			case 'Block':
				$bg = $pfb_webgui_dark ? $pfb['uniblock2'] : $pfb['uniblock'];
				break;
			case 'Permit':
				$bg = $pfb_webgui_dark ? $pfb['unipermit2'] : $pfb['unipermit'];
				break;
			case 'Match':
				$bg = $pfb_webgui_dark ? $pfb['unimatch2'] : $pfb['unimatch'];
				break;
			default:
				$bg = '';
				break;
		}

		if ($bg == 'none') {
			$bg = '';
		}

		$tr_title = match ($rtype) {
			'Block'		=> pfb_text_html('reports.event.ip_block'),
			'Permit'	=> pfb_text_html('reports.event.ip_permit'),
			default		=> pfb_text_html('reports.event.ip_match'),
		};
		print ("<tr title=\"{$tr_title}\" style=\"background-color:{$bg}\">
			<td style=\"white-space: nowrap;\">{$fields[99]}{$dup_cnt}</td>
			<td style=\"white-space: nowrap; text-align: center;\"\>{$src_icons}</td>
			<td>{$fields[97]}{$srcport}<br /><small>{$hostname['src']}</small></td>
			<td>{$rule}&emsp;<small>{$fields[6]}</small></td>
			<td><small>{$fields[2]}</small></td>
			<td style=\"white-space: nowrap; text-align: center;\">{$dst_icons}</td>
			<td>{$fields[98]}{$dstport}&emsp;{$query_port}<br /><small>{$hostname['dst']}</small></td>
			<td title=\"{$pfb_matchtitle}\">{$feed_match_cell}</td>
			<td>{$fields[12]}<br />{$fields[18]}</td>
			<td>—</td>
			<td>—</td>
			<td>—</td>
			</tr>");
	}

	// Collect Previous SRC port
	$p_query_port = $fields[10];

	return array(FALSE, $p_query_port);
}


$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.reports.alerts'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');
$pfb_unified_tint = $pfb_webgui_dark ? 'rgba(255,255,255,.06)' : 'rgba(0,0,0,.05)';
?>

<style>
#Alert_Stats_Retry[hidden] {
	display: none;
}
/* Stats panel: flex columns that shrink and wrap on narrow viewports */
.pfb-stats-row {
	display: flex;
	flex-wrap: wrap;
	gap: 10px;
	align-items: flex-start;
}
.pfb-stats-col {
	flex: 1 1 480px;
	min-width: 0;
}
/* Fit each mounted d3pie SVG inside its column (never scroll); an empty panel mounts none, so its box stays 0 high */
.pfb-stats-col > .pfb-pie-box {
	position: relative;
	aspect-ratio: 560 / 390;
	margin: 0 auto;
	overflow: hidden;
}
.pfb-pie-box > svg, .pfb-pie-zoomed > svg {
	display: block;
	width: 100%;
	height: 100%;
}
.pfb-pie-zoom {
	position: absolute;
	top: 4px;
	right: 4px;
}
.pfb-pie-zoomed {
	height: 70vh;
}
@media (max-width: 991px) {
	.modal-dialog.modal-lg.pfb-pie-zoom-dialog { width: auto; margin: 10px; }
}

@media print {
	.pfb-stats-row { display: block; }
	.pfb-stats-col {
		width: 100% !important;
		float: none !important;
		height: auto !important;
		overflow: visible !important;
		page-break-inside: avoid;
	}
	.panel-body { overflow: visible !important; }
	.pfb-pie-box, .pfb-pie-box > svg { height: auto; }
	.pfb-stats-col, .pfb-pie-box { max-height: none !important; }
	.pfb-pie-zoom { display: none; }
	* { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
.pfb-unified tbody tr:nth-of-type(odd) {
	background-image: linear-gradient(<?=$pfb_unified_tint?>, <?=$pfb_unified_tint?>);
}
</style>


<?php
if (isset($savemsg)) {
	print_info_box($savemsg);
}

if (isset($_REQUEST['savemsg'])) {
	$savemsg = htmlspecialchars($_REQUEST['savemsg']);
	print_info_box($savemsg);
}

if ($log_error !== NULL) {
	print_info_box(pfb_hsc($log_error), 'danger');
}

if (!empty($pfb['filterlogentries']) && ($filter_errors = pfb_alerts_filter_errors($filterfieldsarray))) {
	print_info_box(implode('<br />', $filter_errors), 'danger');
}


pfb_display_top_tabs('reports');

$tab_array   = array();
$tab_array[] = array(pfb_text('tab.reports.unified'),		$active['unified'],	'/pfblockerng/pfblockerng_alerts.php?view=unified');
$tab_array[] = array(pfb_text('tab.reports.alerts'),			$active['alerts'],	'/pfblockerng/pfblockerng_alerts.php');
$tab_array[] = array(pfb_text('tab.reports.ip_block_stats'),		$active['ip_block'],	'/pfblockerng/pfblockerng_alerts.php?view=ip_block_stat');
$tab_array[] = array(pfb_text('tab.reports.ip_permit_stats'),	$active['ip_permit'],	'/pfblockerng/pfblockerng_alerts.php?view=ip_permit_stat');
$tab_array[] = array(pfb_text('tab.reports.ip_match_stats'),		$active['ip_match'],	'/pfblockerng/pfblockerng_alerts.php?view=ip_match_stat');

$tab_array[] = array(pfb_text('tab.reports.dns_reply'),		$active['reply'],		'/pfblockerng/pfblockerng_alerts.php?view=reply');
$tab_array[] = array(pfb_text('tab.reports.dns_reply_stats'),	$active['dnsbl_reply_stat'],	'/pfblockerng/pfblockerng_alerts.php?view=dnsbl_reply_stat');
$tab_array[] = array(pfb_text('tab.reports.dnsbl_block_stats'),	$active['dnsbl'],	'/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat');
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

// Create Form
$form = new Form(FALSE);
$form->setAction('/pfblockerng/pfblockerng_alerts.php');

if ($alert_summary && strpos($alert_view, 'ip_') !== FALSE) {
	// Build 'Shortcut Links' section
	$section = new Form_Section(NULL);
	$section->addInput(new Form_StaticText(
		pfb_text('common.links'),
		'<small>'
		. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.alias') . '</a>&emsp;'
		. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.rules') . '</a>&emsp;'
		. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.logs') . '</a></small>'
	));
	$form->add($section);
}

$section = new Form_Section(pfb_text('reports.settings.title'), 'alertsettings', COLLAPSIBLE|SEC_CLOSED);
$form->add($section);
$form->addGlobal(new Form_Input('pageview', 'pageview', 'hidden', $alert_view));	// the view that a save comes back to

// Build 'Alert Settings' group section
$group = new Form_Group(pfb_text('reports.settings.group'));
$group->add(new Form_Input(
	'pfbunicnt',
	pfb_text('reports.log.unified'),
	'number',
	$pfbunicnt,
	['min' => 0, 'max' => 5000]
))->setHelp(pfb_text_html('reports.log.unified'))
  ->setAttribute('title', pfb_text('reports.settings.entries.title', ['log' => pfb_text('reports.log.unified')]));

$group->add(new Form_Input(
	'pfbdenycnt',
	pfb_text('reports.log.deny'),
	'number',
	$pfbdenycnt,
	['min' => 0, 'max' => 5000]
))->setHelp(pfb_text_html('reports.log.ip_deny'))
  ->setAttribute('title', pfb_text('reports.settings.entries.title', ['log' => pfb_text('reports.log.deny')]));

$group->add(new Form_Input(
	'pfbdnscnt',
	pfb_text('reports.log.dnsbl'),
	'number',
	$pfbdnscnt,
	['min' => 0, 'max' => 5000]
))->setHelp(pfb_text_html('reports.log.dnsbl'))
  ->setAttribute('title', pfb_text('reports.settings.entries.title', ['log' => pfb_text('reports.log.dnsbl')]));

$group->add(new Form_Input(
	'pfbdnsreplycnt',
	pfb_text('reports.log.dns_reply'),
	'number',
	$pfbdnsreplycnt,
	['min' => 0, 'max' => 5000]
))->setHelp(pfb_text_html('reports.log.dns_reply'))
  ->setAttribute('title', pfb_text('reports.settings.entries.title', ['log' => pfb_text('reports.log.dns_reply')]));

$group->add(new Form_Input(
	'pfbpermitcnt',
	pfb_text('reports.log.permit'),
	'number',
	$pfbpermitcnt,
	['min' => 0, 'max' => 5000]
))->setHelp(pfb_text_html('reports.log.ip_permit'))
  ->setAttribute('title', pfb_text('reports.settings.entries.title', ['log' => pfb_text('reports.log.permit')]));

$group->add(new Form_Input(
	'pfbmatchcnt',
	pfb_text('reports.log.match'),
	'number',
	$pfbmatchcnt,
	['min' => 0, 'max' => 5000]
))->setHelp(pfb_text_html('reports.log.ip_match'))
  ->setAttribute('title', pfb_text('reports.settings.entries.title', ['log' => pfb_text('reports.log.match')]));

$group->add(new Form_Checkbox(
	'alertrefresh',
	pfb_text('reports.settings.auto_refresh'),
	NULL,
	$alertrefresh === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('reports.settings.auto_refresh'))->setAttribute('title', pfb_text('reports.settings.auto_refresh.title'));

// Remove 'Save' button when Alert Filtering is enabled to avoid saving incorrect filter entries
if (!$pfb['filterlogentries']) {
	$btn_save = new Form_Button(
		'save',
		pfb_text('common.save'),
		null,
		'fa-solid fa-save'
	);
	$btn_save->removeClass('btn-primary')->addClass('btn-primary btn-xs');
	$group->add(new Form_StaticText(
		NULL,
		$btn_save
	));
}
$section->add($group);

$group = new Form_Group(NULL);
$group->add(new Form_Select(
	'pfbpageload',
	pfb_text('reports.settings.default_page'),
	$pfbpageload,
	$options_pfbpageload
))->setHelp(pfb_text_html('reports.settings.default_page.help'))->setAttribute('style', 'width: auto');

$group->add(new Form_Select(
	'pfbmaxtable',
	'',
	$pfbmaxtable,
	$options_pfbmaxtable
))->setHelp(pfb_text_html('reports.settings.max_rows.help'));

if ($pfb['dnsbl'] === PfbToggle::On) {
	$group->add(new Form_Select(
		'pfbextdns',
		pfb_text('reports.settings.dns_lookup'),
		$pfb['extdns'],
		$options_pfbextdns
	))->setHelp(pfb_text_html('reports.settings.dns_lookup.help'))
	  ->setAttribute('style', 'width: auto');
}
$section->add($group);

$group = new Form_Group(NULL);
$group->add(new Form_Input(
	'ipfilterlimitentries',
	pfb_text('reports.settings.filter_limit.ip'),
	'number',
	$ipfilterlimitentries,
	['min' => 0, 'max' => 2000]
))->setHelp(pfb_text_html('reports.settings.filter_limit.ip.help'))
  ->setAttribute('title', pfb_text('reports.settings.filter_limit.title', ['name' => pfb_text('reports.settings.filter_limit.name')]));

if ($pfb['dnsbl'] === PfbToggle::On) {
	$group->add(new Form_Input(
		'dnsblfilterlimitentries',
		pfb_text('reports.settings.filter_limit.dnsbl'),
		'number',
		$dnsblfilterlimitentries,
		['min' => 0, 'max' => 2000]
	))->setHelp(pfb_text_html('reports.settings.filter_limit.dnsbl.help'))
	  ->setAttribute('title', pfb_text('reports.settings.filter_limit.title', ['name' => pfb_text('reports.settings.filter_limit.dnsbl.help')]));
}

if (pfb_dns_reply_log_active()) {
	$group->add(new Form_Input(
		'dnsfilterlimitentries',
		pfb_text('reports.settings.filter_limit.dns_reply'),
		'number',
		$dnsfilterlimitentries,
		['min' => 0, 'max' => 2000]
	))->setHelp(pfb_text_html('reports.settings.filter_limit.dns_reply.help'))
	  ->setAttribute('title', pfb_text('reports.settings.filter_limit.title', ['name' => pfb_text('reports.settings.filter_limit.dns_reply.help')]));
}
$section->add($group);

$uni_dnsbl_on = $pfb['dnsbl'] === PfbToggle::On;

$group = new Form_Group(pfb_text('reports.settings.colors.light'));
foreach ($uni_defaults as $u_type => $u_cfg) {
	if ($u_cfg['gated'] && !$uni_dnsbl_on) {
		continue;
	}
	$u_key = "uni{$u_type}";
	$group->add(new Form_Input(
		$u_key,
		'',
		'text',
		$pfb[$u_key],
		['placeholder' => $u_cfg['light_default']]
	))->setHelp($u_cfg['light_help'])
	  ->setAttribute('style', "background: {$pfb[$u_key]}")
	  ->setWidth(2);
}
$section->add($group);

$group = new Form_Group(pfb_text('reports.settings.colors.dark'));
foreach ($uni_defaults as $u_type => $u_cfg) {
	if ($u_cfg['gated'] && !$uni_dnsbl_on) {
		continue;
	}
	$u_key = "uni{$u_type}2";
	$group->add(new Form_Input(
		$u_key,
		'',
		'text',
		$pfb[$u_key],
		['placeholder' => $u_cfg['dark_default']]
	))->setHelp($u_cfg['dark_help'])
	  ->setAttribute('style', "background: {$pfb[$u_key]}; color: white;")
	  ->setWidth(2);
}
$section->add($group);

if (pfb_dns_reply_log_active()) {
	$group = new Form_Group(pfb_text('reports.settings.reply'));
	$group->add(new Form_Select(
		'pfbreplytypes',
		'',
		$pfbreplytypes,
		$options_pfbreplytypes,
		TRUE
	))->setHelp(pfb_text_html('reports.settings.reply.types'))
	  ->setAttribute('title', pfb_text('reports.settings.reply.types.title'))
	  ->setWidth(2)
	  ->setAttribute('size', 6);

	$group->add(new Form_Select(
		'pfbreplyrec',
		'',
		$pfbreplyrec,
		$options_pfbreplyrec,
		TRUE
	))->setHelp(pfb_text_html('reports.settings.reply.records'))
	  ->setWidth(2)
	  ->setAttribute('title', pfb_text('reports.settings.reply.records.title'))
	  ->setAttribute('size', 16);

	$section->add($group);
}

$group = new Form_Group(pfb_text('reports.settings.timeline'));
$group->add(new Form_Select(
	'pfbchartcnt',
	'',
	$pfbchartcnt,
	$options_pfbchartcnt
))->setHelp(pfb_text_html('reports.settings.range.help'))
  ->setWidth(4)
  ->setAttribute('title', pfb_text('reports.settings.range.title'))
  ->setAttribute('size', 15);

$group->add(new Form_Select(
	'pfbchartstyle',
	'',
	$pfbchartstyle,
	$options_pfbchartstyle
))->setHelp(pfb_text_html('reports.settings.chart_style'))
  ->setAttribute('title', pfb_text('reports.settings.chart_style.title'))
  ->setWidth(2)
  ->setAttribute('size', 3);

$group->add(new Form_Input(
	'pfbchart1',
	'',
	'text',
	$pfbchart1,
	['placeholder' => '#0C6197']
))->setHelp(pfb_text_html('reports.settings.chart_color1.help'))
  ->setAttribute('style', "background: {$pfbchart1}; color: white;")
  ->setWidth(2);

$group->add(new Form_Input(
	'pfbchart2',
	'',
	'text',
	$pfbchart2,
	['placeholder' => '#7A7A7A']
))->setHelp(pfb_text_html('reports.settings.chart_color2.help'))
  ->setAttribute('style', "background: {$pfbchart2}; color: white;")
  ->setWidth(2);
$section->add($group);

$group = new Form_Group(pfb_text('reports.settings.statistics'));
$group->add(new Form_Select(
	'pfbblockstat',
	pfb_text('reports.settings.hide.ip_block'),
	$pfbblockstat,
	$options_ip_stats,
	TRUE
))->setHelp(pfb_text_html('reports.settings.hide.ip_block.help'))
  ->setAttribute('style', 'width: auto; overflow: hidden;')
  ->setAttribute('size', 15);

$group->add(new Form_Select(
	'pfbpermitstat',
	pfb_text('reports.settings.hide.ip_permit'),
	$pfbpermitstat,
	$options_ip_stats,
	TRUE
))->setHelp(pfb_text_html('reports.settings.hide.ip_permit.help'))
  ->setAttribute('style', 'width: auto; overflow: hidden;')
  ->setAttribute('size', 15);

$group->add(new Form_Select(
	'pfbmatchstat',
	pfb_text('reports.settings.hide.ip_match'),
	$pfbmatchstat,
	$options_ip_stats,
	TRUE
))->setHelp(pfb_text_html('reports.settings.hide.ip_match.help'))
  ->setAttribute('style', 'width: auto; overflow: hidden;')
  ->setAttribute('size', 15);

if ($pfb['dnsbl'] === PfbToggle::On) {
	$group->add(new Form_Select(
		'pfbdnsblstat',
		pfb_text('reports.settings.hide.dnsbl'),
		$pfbdnsblstat,
		$options_pfbdnsblstat,
		TRUE
	))->setHelp(pfb_text_html('reports.settings.hide.dnsbl.help'))
	  ->setAttribute('style', 'width: auto; overflow: hidden;')
	  ->setAttribute('size', 14);
}

if (pfb_dns_reply_log_active()) {
	$group->add(new Form_Select(
		'pfbdnsblreplystat',
		pfb_text('reports.settings.hide.dns_reply'),
		$pfbdnsblreplystat,
		$options_pfbdnsblreplystat,
		TRUE
	))->setHelp(pfb_text_html('reports.settings.hide.dns_reply.help'))
	  ->setAttribute('style', 'width: auto; overflow: hidden;')
	  ->setAttribute('size', 13);
}
$section->add($group);

if (!$alert_summary) {

	// Build 'Alert Filter' group section
	$filterstatus = SEC_CLOSED;
	if ($pfb['filterlogentries']) {
		$filterstatus = SEC_OPEN;
	}
	$filterform = array_replace_recursive($filterfieldsempty, $filterfieldsarray);	// the empty fields are not in the lists
	$section = new Form_Section(pfb_text('reports.filter.title'), 'alertfilter', COLLAPSIBLE|$filterstatus);
	$form->add($section);
}

if (!$alert_summary && $alert_filters !== 'reply') {

	$group = new Form_Group(pfb_text('reports.filter.ip'));
	$group->add(new Form_Input(
		'filterlogentries_ipdate',
		pfb_text('reports.filter.ip.date'),
		'text',
		$filterform[0][99]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.date')]));

	$group->add(new Form_Input(
		'filterlogentries_ipint',
		pfb_text('reports.filter.ip.interface'),
		'text',
		$filterform[0][2]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.interface')]));

	$group->add(new Form_Input(
		'filterlogentries_iprule',
		pfb_text('reports.filter.ip.rule_number_only'),
		'text',
		$filterform[0][0]
	))->setAttribute('title', pfb_text('reports.filter.enter_only', ['name' => pfb_text('reports.filter.name.rule_number')]));

	$group->add(new Form_Input(
		'filterlogentries_ipproto',
		pfb_text('reports.filter.ip.protocol'),
		'text',
		$filterform[0][6]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.protocol')]));
	$section->add($group);

	$group = new Form_Group(NULL);
	$group->add(new Form_Input(
		'filterlogentries_ipsrcip',
		pfb_text('reports.filter.ip.source_address'),
		'text',
		$filterform[0][7]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.source_ip_address')]));

	$group->add(new Form_Input(
		'filterlogentries_ipsrchostname',
		pfb_text('reports.filter.ip.source_hostname'),
		'text',
		$filterform[0][17]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.source_hostname')]));

	$group->add(new Form_Input(
		'filterlogentries_ipsrcport',
		pfb_text('reports.filter.ip.source_port'),
		'text',
		$filterform[0][9]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.source_port')]));
	$section->add($group);

	$group = new Form_Group(NULL);
	$group->add(new Form_Input(
		'filterlogentries_ipdstip',
		pfb_text('reports.filter.ip.destination_address'),
		'text',
		$filterform[0][8]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.destination_ip_address')]));

	$group->add(new Form_Input(
		'filterlogentries_ipdsthostname',
		pfb_text('reports.filter.ip.destination_hostname'),
		'text',
		$filterform[0][16]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.destination_hostname')]));

	$group->add(new Form_Input(
		'filterlogentries_ipdstport',
		pfb_text('reports.filter.ip.destination_port'),
		'text',
		$filterform[0][10]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.destination_port')]));
	$section->add($group);

	$group = new Form_Group(NULL);
	$group->add(new Form_Input(
		'filterlogentries_ipfeed',
		pfb_text('reports.filter.ip.feed'),
		'text',
		$filterform[0][15]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.feed_name')]));

	$group->add(new Form_Input(
		'filterlogentries_ipalias',
		pfb_text('reports.filter.ip.alias'),
		'text',
		$filterform[0][13]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.aliasname')]));

	$group->add(new Form_Input(
		'filterlogentries_ipgeoip',
		pfb_text('reports.filter.ip.geoip'),
		'text',
		$filterform[0][12]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.geoip')]))
	  ->setwidth(2);

	$group->add(new Form_Input(
		'filterlogentries_ipasn',
		pfb_text('reports.filter.ip.asn'),
		'text',
		$filterform[0][18]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.asn')]))
	  ->setwidth(2);
	$section->add($group);

	if ($pfb['dnsbl'] === PfbToggle::On) {
		$group = new Form_Group(pfb_text('reports.log.dnsbl'));
		$group->add(new Form_Input(
			'filterlogentries_dnsbldate',
			pfb_text('reports.filter.dnsbl.date'),
			'text',
			$filterform[1][99]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.date')]));

		$group->add(new Form_Input(
			'filterlogentries_dnsblint',
			pfb_text('reports.filter.dnsbl.interface'),
			'text',
			$filterform[1][2]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.interface')]));
		$section->add($group);

		$group = new Form_Group(NULL);
		$group->add(new Form_Input(
			'filterlogentries_dnsbldomain',
			pfb_text('reports.filter.dnsbl.domain'),
			'text',
			$filterform[1][8]
		))->setAttribute('title', pfb_text('reports.filter.by_domain'));

		$group->add(new Form_Input(
			'filterlogentries_dnsblsrcip',
			pfb_text('reports.filter.dnsbl.source_address'),
			'text',
			$filterform[1][7]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.source_ip_address')]));

		$group->add(new Form_Input(
			'filterlogentries_dnsblsrchostname',
			pfb_text('reports.filter.dnsbl.source_hostname'),
			'text',
			$filterform[1][17]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.source_hostname')]));
		$section->add($group);

		$group = new Form_Group(NULL);
		$group->add(new Form_Input(
			'filterlogentries_dnsblfeed',
			pfb_text('reports.filter.dnsbl.feed'),
			'text',
			$filterform[1][15]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.feed_name')]));

		$group->add(new Form_Input(
			'filterlogentries_dnsblgroup',
			pfb_text('reports.filter.dnsbl.group'),
			'text',
			$filterform[1][13]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.group_name')]));
		$section->add($group);

		$f19_title = pfb_text('reports.filter.dnsbl.blocking_type');
		$group = new Form_Group(NULL);
		$group->add(new Form_Input(
			'filterlogentries_dnsbltype',
			$f19_title,
			'text',
			$filterform[1][19]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => $f19_title]));

		$group->add(new Form_Input(
			'filterlogentries_dnsblmode',
			pfb_text('reports.filter.dnsbl.blocking_mode'),
			'text',
			$filterform[1][20]
		))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dnsbl_blocking_mode')]));
		$group->add(new Form_Input(
			'filterlogentries_dnsbltransport',
			pfb_text('reports.filter.dnsbl.transport'),
			'text',
			$filterform[1][21]
		))->setAttribute('title', pfb_text('reports.filter.by_transport'));
		$section->add($group);
		$group = new Form_Group(NULL);
		$group->add(new Form_Input('filterlogentries_dnsbllistenerip', pfb_text('reports.filter.dnsbl.receiving_ip'), 'text', $filterform[1][22]))
			->setAttribute('title', pfb_text('reports.filter.by_receiving_ip'));
		$group->add(new Form_Input('filterlogentries_dnsbllistenerinterface', pfb_text('reports.filter.dnsbl.receiving_interface'), 'text', $filterform[1][23]))
			->setAttribute('title', pfb_text('reports.filter.by_receiving_interface'));
		if ($filterform[1][24] !== '') {
			$group->add(new Form_Input('filterlogentries_dnsblagent', pfb_text('reports.filter.dnsbl.stats_agent'), 'text', $filterform[1][24]));
		}
		$section->add($group);
	}
}

if (!$alert_summary && $alert_filters !== '') {

	$group = new Form_Group(pfb_text('reports.log.dns_reply'));
	$group->add(new Form_Input(
		'filterlogentries_replydate',
		pfb_text('reports.filter.reply.date'),
		'text',
		$filterform[2][89]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_date')]));

	$group->add(new Form_Input(
		'filterlogentries_replydomain',
		pfb_text('reports.filter.reply.domain'),
		'text',
		$filterform[2][85]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_domain')]));
	$section->add($group);

	$group = new Form_Group(NULL);
	$group->add(new Form_Input(
		'filterlogentries_replysrcip',
		pfb_text('reports.filter.reply.source_ip'),
		'text',
		$filterform[2][86]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_src_ip')]));

	$group->add(new Form_Input(
		'filterlogentries_replydstip',
		pfb_text('reports.filter.reply.resolved_ip'),
		'text',
		$filterform[2][87]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_resolved_ip')]));

	$group->add(new Form_Input(
		'filterlogentries_replygeoip',
		pfb_text('reports.filter.reply.geoip'),
		'text',
		$filterform[2][88]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_geoip')]))
	  ->setwidth(2);
	$section->add($group);

	$group = new Form_Group(NULL);
	$group->add(new Form_Input(
		'filterlogentries_replytype',
		pfb_text('reports.filter.reply.type'),
		'text',
		$filterform[2][81]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_type')]));

	$group->add(new Form_Input(
		'filterlogentries_replyorec',
		pfb_text('reports.filter.reply.original_record'),
		'text',
		$filterform[2][82]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_orig_record')]));

	$group->add(new Form_Input(
		'filterlogentries_replyrec',
		pfb_text('reports.filter.reply.dns_record'),
		'text',
		$filterform[2][83]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_record')]));

	$group->add(new Form_Input(
		'filterlogentries_replyttl',
		pfb_text('reports.filter.reply.ttl'),
		'text',
		$filterform[2][84]
	))->setAttribute('title', pfb_text('reports.filter.enter', ['name' => pfb_text('reports.filter.name.dns_reply_ttl')]));
	$section->add($group);
	$group = new Form_Group(NULL);
	$group->add(new Form_Input(
		'filterlogentries_replytransport',
		pfb_text('reports.filter.reply.transport'),
		'text',
		$filterform[2][90]
	))->setAttribute('title', pfb_text('reports.filter.by_transport'));
	$section->add($group);
	$group = new Form_Group(NULL);
	$group->add(new Form_Input('filterlogentries_replylistenerip', pfb_text('reports.filter.reply.receiving_ip'), 'text', $filterform[2][91]))
		->setAttribute('title', pfb_text('reports.filter.by_receiving_ip'));
	$group->add(new Form_Input('filterlogentries_replylistenerinterface', pfb_text('reports.filter.reply.receiving_interface'), 'text', $filterform[2][92]))
		->setAttribute('title', pfb_text('reports.filter.by_receiving_interface'));
	$section->add($group);
}

if (!$alert_summary) {
	$group = new Form_Group(NULL);
	$btnsubmit = new Form_Button(
		'filterlogentries_submit',
		pfb_text('reports.filter.apply'),
		NULL,
		'fa-solid fa-filter'
	);
	$btnsubmit->removeClass('btn-primary')->addClass('btn-primary btn-xs');

	$btnclear = new Form_Button(
		'filterlogentries_clear',
		pfb_text('reports.filter.clear'),
		NULL,
		'fa-filter fa-solid fa-rotate-180'
	);
	$btnclear->removeClass('btn-primary')->addClass('btn-danger btn-xs');

	// In one column: in two of their own, a longer translation runs under the next button
	$group->add(new Form_StaticText(
		'',
		$btnsubmit . ' ' . $btnclear
	));
	$section->add($group);

	$group = new Form_Group(NULL);
	$group->add(new Form_StaticText(
		'',
		pfb_text_html('reports.filter.no_save')
		. '&emsp;<div class="infoblock">'
		. '<p>' . pfb_text_html('reports.filter.help', [], [
			'link' => '<a href="https://regexr.com/" target="_blank" rel="noopener noreferrer">' . pfb_text_html('reports.filter.help.link') . '</a>']) . '</p>'
		. '<dl><dt><code>^80$</code></dt><dd>' . pfb_text_html('reports.filter.help.port') . '</dd>'
		. '<dt><code>^80$|^8080$</code></dt><dd>' . pfb_text_html('reports.filter.help.ports') . '</dd></dl>'
		. '</div>'
	));
	$section->add($group);

	// issue #1508: how long a Domain or IP Unlock lasts
	$section = new Form_Section(pfb_text('reports.unlock.title'));
	$section->addInput(new Form_Select(
		'unlock_duration',
		pfb_text('reports.unlock.duration'),
		(string) PFB_UNLOCK_DURATION_DEFAULT,
		pfb_unlock_durations()
	))->setHelp(pfb_text_html('reports.unlock.duration.help'));
	$form->add($section);

	$form->addGlobal(new Form_Input('domain', 'domain', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_customlist', 'dnsbl_customlist', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_permitlist', 'dnsbl_permitlist', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_policy', 'dnsbl_policy', 'hidden', ''));
	$form->addGlobal(new Form_Input('table', 'table', 'hidden', ''));
	$form->addGlobal(new Form_Input('descr', 'descr', 'hidden', ''));
	$form->addGlobal(new Form_Input('ip', 'ip', 'hidden', ''));
	$form->addGlobal(new Form_Input('addexempt', 'addexempt', 'hidden', ''));
	$form->addGlobal(new Form_Input('exempt_list', 'exempt_list', 'hidden', ''));
	$form->addGlobal(new Form_Input('addwhitelistdom', 'addwhitelistdom', 'hidden', ''));
	$form->addGlobal(new Form_Input('entry_delete', 'entry_delete', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_wildcard', 'dnsbl_wildcard', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_exclude', 'dnsbl_exclude', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_remove', 'dnsbl_remove', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_type', 'dnsbl_type', 'hidden', ''));
	$form->addGlobal(new Form_Input('dnsbl_add', 'dnsbl_add', 'hidden', ''));
	$form->addGlobal(new Form_Input('ip_remove', 'ip_remove', 'hidden', ''));
	$form->addGlobal(new Form_Input('ip_white', 'ip_white', 'hidden', ''));
	$form->addGlobal(new Form_Input('alert_view', 'alert_view', 'hidden', $alert_view));
}
print($form);

if (!$alert_summary):

	// Print Unlocked IPs and Domain table
	if (!empty($ip_unlock) || !empty($dnsbl_unlock)): ?>

<div class="panel panel-default" style="display: inline-block; width: 100%;">
	<div class="panel-heading">
		<h2 class="panel-title">&nbsp;<?=pfb_text_html('reports.unlocked.title')?></h2>
	</div>

	<?php
		$height = min( max( array( max(count($ip_unlocks), 1), max(count($dnsbl_unlock), 1))) * 63, 200);
		foreach (array( array($ip_unlocks, pfb_text_html('reports.unlocked.ips'), pfb_text_html('reports.unlocked.table')),
				array($dnsbl_unlock, pfb_text_html('reports.unlocked.domains'), pfb_text_html('reports.column.type'))) as $key => $data):

			$float = $key %2 ? 'right' : 'left';
	?>

	<div style="float: <?=$float;?>; width: 50%; height: <?=$height;?>px; overflow-y: scroll;">
		<div class="panel-body">
			<table class="table table-striped table-hover table-compact sortable-theme-bootstrap" data-sortable>
			<thead>
				<tr>
					<th><?=$data[1]?></th>
					<th><?=$data[2]?></th>
				</tr>
			</thead>
			<tbody>
	<?php
			foreach ($data[0] as $entry => $type) {
				$kind = ($key == 0) ? 'ip' : 'dnsbl';
				$lock = FALSE;
				$time = date('Y-m-d H:i', $type['expires']);
				if ($kind === 'dnsbl') { // issue #1508: each domain unlock or temporary lock shows when it ends
					$lock = !empty($type['lock']);
					$until = ' ' . ($lock ? pfb_text('reports.unlocked.locked_until', ['time' => $time]) : pfb_text('reports.unlocked.until', ['time' => $time]));
					$type = $type['type'];
				} else { // issue #1508: each IP unlock shows when it ends, and whether Core keeps the set queued behind an Update
					$until = ' ' . pfb_text('reports.unlocked.until', ['time' => $time]) . ($ip_unlock_queued ? ' ' . pfb_text('reports.unlocked.queued') : '');
					$entry = $type['address'];
					$type = $type['table'];
				}
				$actions = pfb_alerts_unlocked_entry_actions($kind, (string) $entry, (string) $type, $clists, $lock);
				$alert = $actions['alert'];
				$unlock = $actions['unlock'];
				$supp = $actions['supp'];

				print ("<tr><td>&nbsp;{$alert}&emsp;{$unlock}&emsp;{$supp}&emsp;" . htmlspecialchars($entry) . "</td><td>" . htmlspecialchars($type . $until) . "</td></tr>");
			}
	?>
			</tbody>
			</table>
		</div>
	</div>
		<?php endforeach; ?>
</div>
	<?php
	endif; // End Print Unlocked IPs and Domain table

	// Create four output windows 'Block', 'DNSBL', 'Permit' and 'Match' -> 'Alerts Tab'
	// or Create DNS Reply Tab
	// or Create Unified Log Tab

	$skipcount 	= 0;
	$counter 	= array('Block' => 0, 'Permit' => 0, 'Match' => 0, 'Unified' => 0, 'DNSBL' => 0, 'DNS' => 0);
	$dup		= array('Block' => 0, 'Permit' => 0, 'Match' => 0, 'DNSBL' => 0, 'Unified' => 0);

	// Suppress user-defined reply types
	if (isset($pfbreplytypes) && !empty($pfbreplytypes[0])) {
		$pfbreplytypes = array_flip($pfbreplytypes);
	} else {
		unset($pfbreplytypes);
	}

	if (isset($pfbreplyrec) && !empty($pfbreplyrec[0])) {
		$pfbreplyrec = array_flip($pfbreplyrec);
	} else {
		unset($pfbreplyrec);
	}

	$log_names	= array(	'Block'		=> pfb_text_html('reports.log.block'),
				'DNSBL'		=> pfb_text_html('reports.log.dnsbl'),
				'DNS Reply'	=> pfb_text_html('reports.log.dns_reply'),
				'Permit'	=> pfb_text_html('reports.log.permit'),
				'Match'		=> pfb_text_html('reports.log.match'),
				'Unified'	=> pfb_text_html('reports.log.unified'));
	foreach (array (	'Block'		=> "{$pfb['ip_blocklog']}",
				'DNSBL Block'	=> "{$pfb['dnslog']}",
				'DNSBL'		=> "{$pfb['dnslog']}",
				'DNS Reply'	=> "{$pfb['dnsreplylog']}",
				'Permit'	=> "{$pfb['ip_permitlog']}",
				'Match'		=> "{$pfb['ip_matchlog']}",
				'Unified'	=> "{$pfb['unilog']}") as $logtype => $pfb_log ):

		// $pfbentries gets a definite default here (issue #809, same approach as
		// $folder above): every reachable path below overwrites it before the
		// post-switch reads (the "Skip table output" gate, the Unified early-exit
		// call, the <tfoot> message) -- the `continue 2` paths skip those reads too.
		// The default makes that provable to PHPStan instead of relying on it to
		// trace the switch/if/continue control flow.
		$pfbentries = 0;

		// Validate Alert view and Log type
		switch ($alert_view) {
			case 'alert':
				if ($pfb['dnsbl'] === PfbToggle::On) {
					$pfbentries = "{$pfbdnscnt}";
					if ($pfb['filterlogentries'] && $dnsblfilterlimitentries != 0) {
						$pfbentries = $dnsblfilterlimitentries;
					}

					if ($logtype == 'DNSBL Block') {
						continue 2;
					}
					elseif ($logtype == 'DNSBL') {
						break;
					}
				}

				if ($logtype == 'Block') {
					$rtype = 'Block';
					$pfbentries = "{$pfbdenycnt}";
					if ($pfb['filterlogentries'] && $ipfilterlimitentries != 0) {
						$pfbentries = $ipfilterlimitentries;
					}
					break;
				}
				elseif ($logtype == 'Permit') {
					$rtype = 'Permit';
					$pfbentries = "{$pfbpermitcnt}";
					if ($pfb['filterlogentries'] && $ipfilterlimitentries != 0) {
						$pfbentries = $ipfilterlimitentries;
					}
					break;
				}
				elseif ($logtype == 'Match') {
					$rtype = 'Match';
					$pfbentries = "{$pfbmatchcnt}";
					if ($pfb['filterlogentries'] && $ipfilterlimitentries != 0) {
						$pfbentries = $ipfilterlimitentries;
					}
					break;
				}
				continue 2;
			case 'reply':
				if ($logtype == 'DNS Reply') {
					$pfbentries = "{$pfbdnsreplycnt}";
					if ($pfb['filterlogentries'] && $dnsfilterlimitentries != 0) {
						$pfbentries = $dnsfilterlimitentries;
					}
					break;
				}
				continue 2;
			case 'unified':
				if ($logtype == 'Unified') {
					$pfbentries = "{$pfbunicnt}";
					break;
				}
				continue 2;
			default:
				continue 2;
		}

		// Skip table output if $pfbentries is zero.
		if ($pfbentries == 0 && $skipcount != 5) {
			$skipcount++;
			continue;
		}

		$pfb_log = pfb_core_log($pfb_log, $log_error);
		if ($log_error !== NULL) {
			print_info_box($log_names[$logtype] . ': ' . pfb_hsc($log_error), 'danger');
			continue;
		}

		$ipfilterlimit = $dnsblfilterlimit = $dnsfilterlimit = FALSE;
		?>

<div class="panel panel-default" style="width: 100%;">
	<div class="panel-heading">
		<h2 class="panel-title">
			<? if ($alertrefresh === PfbToggle::On): ?>
			<i class="fa-solid fa-pause-circle" id="PauseRefresh" " title="<?=pfb_text_html('reports.refresh.pause')?>"></i>&nbsp;
			<? endif; ?>
			<?=$log_names[$logtype]?><small>-&nbsp;<?=pfb_text_html('reports.log.last', ['count' => (string) $pfbentries])?></small>
		</h2>
	</div>
	<div class="panel-body">
		<div class="table-responsive">
		<table style="width: 100%;" class="table table-striped table-hover table-compact sortable-theme-bootstrap<?= $logtype == 'Unified' ? ' pfb-unified' : '' ?>" data-sortable>

	<?php
		// Create Unified Report
		$handle = FALSE;
		$p_query_port = '';
		if ($logtype == 'Unified' && file_exists("{$pfb_log}")) {
	?>
			<thead>
				<tr>
					<th style="max-width:5%;"><?=pfb_text_html('reports.column.date')?></th>
					<th style="max-width:1%;"><!----- Buttons -----></th>
					<th style="max-width:10%;"><?=pfb_text_html('reports.column.src')?></th>
					<th style="max-width:3%;"><?=pfb_text_html('reports.column.rule_or_mode')?></th>
					<th style="max-width:20%;"><?=pfb_text_html('reports.column.interface_or_ttl')?></th>
					<th style="max-width:1%;"><!----- Buttons -----></th>
					<th style="max-width:20%;"><?=pfb_text_html('reports.column.destination')?></th>
					<th style="max-width:20%;"><?=pfb_text_html('reports.column.resolved_or_feed')?></th>
					<th style="max-width:20%;"><?=pfb_text_html('reports.column.geoip')?></th>
					<th><?=pfb_text_html('reports.column.transport')?></th>
					<th><?=pfb_text_html('reports.column.receiving_ip')?></th>
					<th title="<?=pfb_text_html('reports.column.receiving_interface.title')?>"><?=pfb_text_html('reports.column.receiving_interface')?></th>
				</tr>
			</thead>
			<tbody>
	<?php
			// This loop reads the reversed log via a popen() stream (no on-disk .rev
			// copy, issue #809) and breaks as soon as pfb_alerts_unified_scan_done()
			// determines no converter (convert_dnsbl_log() / convert_dns_reply_log() /
			// convert_ip_log()) can render another row -- see that helper for the exact
			// non-filter/filter mode conditions. If any per-type filter-limit knob is 0
			// (unlimited) its flag never sets and this still scans to EOF, exactly as before.
			// issue #1369: every fgetcsv() call reading these logs (all 5 sites in this
			// file) passes an explicit empty escape argument, matching
			// Core's CSV quoting -- a bare fgetcsv() defaults to a backslash
			// escape char, which would mis-parse a literal backslash inside a quoted ASN
			// domain/name field (RFC4180 has no escape char at all; PHP's default is a
			// non-standard extension the two sides must agree on to round-trip).
			if (($handle = @popen('/usr/bin/tail -r ' . escapeshellarg($pfb_log), 'r')) !== FALSE) {
				while (($fields = @fgetcsv($handle, 0, ',', '"', '')) !== FALSE) {

					if (pfb_alerts_unified_scan_done($pfb['filterlogentries'], $counter['Unified'], $pfbentries, $ipfilterlimit, $dnsblfilterlimit, $dnsfilterlimit)) {
						break;
					}

					// Filter Unified Log for specific Log Types
					if ($pfb['filterlogentries'] && !isset($filter_unified[$fields[0]])) {
						continue;
					}

					switch ($fields[0]) {
						case 'DNSBL-Full':
						case 'DNSBL-1x1':
						case 'DNSBL-HTTPS':
						case 'DNSBL-python':
							convert_dnsbl_log('Unified', $fields);
							break;
						case 'DNS-reply':

							// Suppress user-defined reply types
							if (isset($pfbreplytypes) && isset($pfbreplytypes[$fields[2]])) {
								continue 2;
							}

							// Suppress user-defined DNS Records
							if (isset($pfbreplyrec) && (isset($pfbreplyrec[$fields[3]]) || isset($pfbreplyrec[$fields[4]]))) {
								continue 2;
							}

							convert_dns_reply_log('Unified', $fields);
							break;
						case 'Block':
						case 'Permit':
						case 'Match':
							$rtype = array_shift($fields); // Remove Unified log prefix field
							convert_ip_log('Unified', $fields, $p_query_port, $rtype);
							break;
						default:
							break;
					}
				}
			}
			if ($handle) {
				@pclose($handle);
			}
		}

		// Process dns array for DNSBL and generate output
		if (($logtype == 'DNSBL Block' || $logtype == 'DNSBL') && file_exists("{$pfb_log}")) {
	?>
			<thead>
				<tr>
					<th><?=pfb_text_html('reports.column.date')?></th>
					<th><?=pfb_text_html('reports.column.interface')?></th>
					<th><?=pfb_text_html('reports.column.source')?></th>
					<th style="width: 5.3%;"><!----- Buttons -----></th>
					<th><?=$logtype == 'DNSBL' ? pfb_text_html('reports.column.domain_block_mode') : pfb_text_html('reports.column.domain_referer')?></th>
					<th><?=pfb_text_html('reports.column.feed_group')?></th>
					<th><?=pfb_text_html('reports.column.transport')?></th>
					<th><?=pfb_text_html('reports.column.receiving_ip')?></th>
					<th title="<?=pfb_text_html('reports.column.receiving_interface.title')?>"><?=pfb_text_html('reports.column.receiving_interface')?></th>
				</tr>
			</thead>
			<tbody>
	<?php
			// ADR-65: a single streaming pass -- rows render straight from their own
			// logged fields now, so there is nothing left to batch-prefetch between passes.
			if (($handle = @popen('/usr/bin/tail -r ' . escapeshellarg($pfb_log), 'r')) !== FALSE) {
				while (($fields = @fgetcsv($handle, 0, ',', '"', '')) !== FALSE) {

					// Remove and record duplicate entries
					if ($fields[9] == '-') {
						$dup['DNSBL']++;
						continue;
					}
					if (convert_dnsbl_log('non_unified', $fields)) {
						break;
					}
					$dup['DNSBL'] = 0;
				}
			}
			if ($handle) {
				@pclose($handle);
			}
		}

		// Process DNS Reply log and generate output
		if ($logtype == 'DNS Reply' && file_exists("{$pfb_log}")) {
	?>
			<thead>
				<tr>
					<th style="width:10%"><?=pfb_text_html('reports.column.date')?></th>
					<th style="width:10%"><?=pfb_text_html('reports.column.source')?></th>
					<th style="width:3%"><?=pfb_text_html('reports.column.reply_type')?></th>
					<th style="width:3%"><?=pfb_text_html('reports.column.original_record')?></th>
					<th style="width:3%"><?=pfb_text_html('reports.column.dns_record')?></th>
					<th style="width:1%"><!----- Buttons -----></th>
					<th style="width:15%"><?=pfb_text_html('reports.column.domain')?></th>
					<th style="width:4%" title="<?=pfb_text_html('reports.column.ttl.title')?>"><?=pfb_text_html('reports.column.ttl')?></th>
					<th style="width:15%"><?=pfb_text_html('reports.column.resolved')?></th>
					<th style="width:3%"><?=pfb_text_html('reports.column.geoip')?></th>
					<th><?=pfb_text_html('reports.column.transport')?></th>
					<th><?=pfb_text_html('reports.column.receiving_ip')?></th>
					<th title="<?=pfb_text_html('reports.column.receiving_interface.title')?>"><?=pfb_text_html('reports.column.receiving_interface')?></th>
				</tr>
			</thead>
			<tbody>
	<?php
			if (($handle = @popen('/usr/bin/tail -r ' . escapeshellarg($pfb_log), 'r')) !== FALSE) {
				while (($fields = @fgetcsv($handle, 0, ',', '"', '')) !== FALSE) {

					// Suppress user-defined reply types
					if (isset($pfbreplytypes) && isset($pfbreplytypes[$fields[2]])) {
						continue;
					}

					// Suppress user-defined DNS Records
					if (isset($pfbreplyrec) && (isset($pfbreplyrec[$fields[3]]) || isset($pfbreplyrec[$fields[4]]))) {
						continue;
					}

					if (convert_dns_reply_log('non_unified', $fields)) {
						break;
					}
				}
			}
			if ($handle) {
				@pclose($handle);
			}
		}

		// Process Deny/Permit/Match and generate output
		if (($logtype == 'Block' || $logtype == 'Permit' || $logtype == 'Match') && file_exists("{$pfb_log}")) {

	?>
		<thead>
			<tr>
				<th><?=pfb_text_html('reports.column.date')?></th>
				<th><?=pfb_text_html('reports.column.interface')?></th>
				<th><?=pfb_text_html('reports.column.rule')?></th>
				<th><?=pfb_text_html('reports.column.protocol')?></th>
				<th><!----- Buttons -----></th>
				<th><?=pfb_text_html('reports.column.source')?></th>
				<th><!----- Buttons -----></th>
				<th><?=pfb_text_html('reports.column.destination')?></th>
				<th><?=$pfb['asn_reporting'] != 'disabled' ? pfb_text_html('reports.column.geoip_asn') : pfb_text_html('reports.column.geoip')?></th>
				<th><?=pfb_text_html('reports.column.feed')?></th>
			</tr>
		</thead>
		<tbody>
	<?php

			$p_query_port = '';
			// $rtype is set above (case 'alert' of the switch($alert_view) block, same
			// $logtype iteration) whenever this Block/Permit/Match section is reached;
			// PHPStan can't trace that correlation, so this coalesce is a runtime no-op
			// that keeps every read below provably defined -- same idiom the two-pass
			// branch below already uses.
			$rtype = $rtype ?? '';

			// issue #809 scope guard: batching below only runs when a finite row bound
			// exists -- non-filter mode (bound $pfbentries), or filter mode with a real
			// per-row limit ($ipfilterlimitentries != 0) AND real filter fields set.
			// Otherwise the log genuinely scans to EOF (unbounded buffer unsafe), so both
			// cases keep the single-pass streaming loop. See docs/misc/alerts-reports-pipeline.md.
			// issue #1497: $ipfilterlimitentries is now an explicit top-of-page
			// assignment (was a ${"$type"} variable-variable loop PHPStan couldn't
			// trace), so it is provably defined here -- no coalesce needed.
			$ip_two_pass = !$pfb['filterlogentries'] || ($ipfilterlimitentries != 0 && !empty($filterfieldsarray[0]));

			if (!$ip_two_pass) {
				if (($handle = @popen('/usr/bin/tail -r ' . escapeshellarg($pfb_log), 'r')) !== FALSE) {
					while (($fields = @fgetcsv($handle, 0, ',', '"', '')) !== FALSE) {
						$last_fld = array_pop($fields);

						// Remove and record duplicate entries
						if ($last_fld == '-') {
							$dup[$rtype]++;
							continue;
						}

						$convert_ip = convert_ip_log('non_unified', $fields, $p_query_port, $rtype);
						if ($convert_ip[0]) {
							break;
						} else {
							$p_query_port	= $convert_ip[1];
						}
					}
				}
				if ($handle) {
					@pclose($handle);
				}
			} else {
				// Two passes over the reversed log instead of one: render-time IP lookups for
				// every buffered row are batched via pfb_ip_prefetch() into one call of Core's
				// CheckListed. Buffer entries: array($fields, TRUE) (accepted row), int N
				// (N dup-marker lines), or array('rej'=>TRUE,'dup'=>N) (a mixed dup/reject run
				// collapsed to one gap marker). Bound + correctness proof:
				// docs/misc/alerts-reports-pipeline.md; compression logic is
				// pfb_alerts_ip_buffer_push() (pfblockerng.inc), pinned by AlertsBufferReplayTest.
				$ip_buffered	  = array();
				$ip_accepted_seen = 0;
				if (($handle = @popen('/usr/bin/tail -r ' . escapeshellarg($pfb_log), 'r')) !== FALSE) {
					while (($fields = @fgetcsv($handle, 0, ',', '"', '')) !== FALSE) {
						$last_fld = array_pop($fields);

						// Duplicate-marker line: extend the current run.
						if ($last_fld == '-') {
							pfb_alerts_ip_buffer_push($ip_buffered, 'dup');
							continue;
						}

						// issue #1369: a legacy/malformed row's field count never matches
						// the current schema -- fold it into the SAME gap-marker path as a
						// filtered row, so it is never buffered and never reaches Pass 1.5's
						// pfb_ip_render_query() (which assumes the current schema's fixed
						// indices) or pfb_match_filter_field() below. convert_ip_log()'s own
						// guard is a backstop for the OTHER two callers, not the only one here.
						if (!pfb_ip_log_row_schema_ok($fields, 'non_unified')) {
							pfb_alerts_ip_buffer_push($ip_buffered, 'reject');
							continue;
						}

						// Filter-mode acceptance, replicated with the SAME function
						// convert_ip_log() itself calls -- on a COPY, since Pass 2 must
						// replay the buffered $fields UNMODIFIED (convert_ip_log() does this
						// exact reorder itself, as its own first line).
						$accepted = TRUE;
						if ($pfb['filterlogentries']) {
							$ip_copy = $fields;
							$ip_copy[99] = array_shift($ip_copy);
							$accepted = pfb_match_filter_field($ip_copy, $filterfieldsarray[0]);
						}

						// Rejected line: fold into a gap marker. The row's fields are
						// deliberately NOT kept -- see the constant-effect argument above.
						if (!$accepted) {
							pfb_alerts_ip_buffer_push($ip_buffered, 'reject');
							continue;
						}

						// Accepted row: buffered POST-dup-pop, PRE-reorder -- exactly the
						// shape convert_ip_log() itself expects as input.
						$ip_buffered[] = array($fields, TRUE);
						$ip_accepted_seen++;

						if ($ip_accepted_seen >= ($pfbentries + 1)) {
							break;
						}
					}
				}
				if ($handle) {
					@pclose($handle);
				}

				// Pass 1.5: ask Core about every ACCEPTED buffered row at once, as pfb_ip_render_attribution() would
				// one by one. int runs and gap markers carry no fields; a row of no list renders as logged.
				$ip_asks = array();
				foreach ($ip_buffered as $ip_entry) {
					if (is_int($ip_entry) || isset($ip_entry['rej'])) {
						continue;
					}
					$ip_copy = $ip_entry[0];
					$ip_copy[99] = array_shift($ip_copy);
					if (pfb_ip_row_of_a_list($ip_copy)) {
						$ip_asks[] = pfb_ip_render_query($ip_copy)['ask'];
					}
				}
				pfb_ip_prefetch($ip_asks);

				// Pass 2 (render): replay the buffer in the same (reversed) order via
				// pfb_alerts_ip_replay_step() (pfblockerng.inc; decode contract documented
				// there), unit-pinned by AlertsBufferReplayTest -- 'render' rows replay through
				// the unchanged convert_ip_log() loop body, whose attribution finds its rows asked about
				// already. $rtype was already coalesced above (the
				// $ipfilterlimitentries coalesce note), so it is provably defined here.
				foreach ($ip_buffered as $ip_entry) {
					$ip_step = pfb_alerts_ip_replay_step($ip_entry);
					if (isset($ip_step['dup_add'])) {
						$dup[$rtype] += $ip_step['dup_add'];
						continue;
					}
					if (isset($ip_step['gap'])) {
						$dup[$rtype] = $ip_step['gap'];
						$p_query_port = '';
						continue;
					}
					$fields = $ip_step['render'];

					$convert_ip = convert_ip_log('non_unified', $fields, $p_query_port, $rtype);
					if ($convert_ip[0]) {
						break;
					} else {
						$p_query_port	= $convert_ip[1];
					}
				}
			}
		}
	?>
		</tbody>
		<tfoot>
	<?php
		// $logtype only ever takes the seven literal keys of the foreach array above
		// (issue #809's same reasoning as $pfbentries's default), so every case below
		// is exhaustive in practice -- but PHPStan can't narrow the switch subject to
		// that literal union, so it treats the (unreachable) default as leaving these
		// unset. Behaviour-neutral defaults keep the post-switch reads provably defined.
		$colspan = '';
		$fcounter = 0;
		$pfbfilterlimit = FALSE;
		// $rtype is set above (case 'alert' of the switch($alert_view) block) whenever
		// $logtype is 'Block'/'Permit'/'Match' -- the only way the case below is
		// reached -- but the tbody's own coalesce above only runs when file_exists()
		// gates it TRUE (a fresh-install log-not-yet-created iteration skips it), so
		// this file-scope read needs its own no-op coalesce.
		$rtype = $rtype ?? '';
		switch ($logtype) {
			case 'Block':
			case 'Permit':
			case 'Match':
				$colspan = "colspan='10'";
				$fcounter = $counter[$rtype];
				$pfbfilterlimit = $ipfilterlimit;
				break;
			case 'DNSBL Block':
			case 'DNSBL':
				$colspan = "colspan='9'";
				$fcounter = $counter['DNSBL'];
				$pfbfilterlimit = $dnsblfilterlimit;
				break;
			case 'DNS Reply':
				$colspan = "colspan='13'";
				$fcounter = $counter['DNS'];
				$pfbfilterlimit = $dnsfilterlimit;
				break;
			case 'Unified':
				$colspan = "colspan='12'";

				if ($pfb['filterlogentries']) {
					$pfbfilterlimit = FALSE;
					if ($ipfilterlimit && $dnsblfilterlimit && $dnsfilterlimit) {
						$pfbfilterlimit = TRUE;
					}
					$fcounter = 0;
					foreach ($counter as $c) {
						$fcounter += $c;
					}
				}
				else {
					$pfbfilterlimit = FALSE;
					$fcounter = $counter['Unified'];
				}
				break;
			default:
				break;
		}

		// Print final table info
		$msg = '';
		if ($pfbfilterlimit) {
			$msg = ' - ' . pfb_text_html('reports.log.limit_reached');
		} elseif (!$pfb['filterlogentries'] && $pfbentries != $fcounter) {
			$msg = ' - ' . pfb_text_html('reports.log.insufficient');
		}

		$found = $logtype == 'Unified'
			? pfb_text_html('reports.log.found_unified', ['count' => (string) $fcounter])
			: pfb_text_html('reports.log.found', ['count' => (string) $fcounter]);

		print ("			<td {$colspan} style='font-size:10px; color: red; background-color: rgba(128, 128, 128, 0.2);' >{$found}{$msg}</td>");
		$fcounter = 0; $msg = '';
	?>

		</tfoot>
	</table>
	</div>
</div>
</div>
	<?php
		endforeach;	// End - Create four output windows ('Deny', 'DNSBL', 'Permit' and 'Match') or DNS Reply or Unified Log
	?>

<!-- Show Icon Legend -->
<div class="infoblock">
<div class="alert alert-info clearfix" role="alert">
	<dl class="dl-horizontal responsive">
		<dt><?=pfb_text_html('reports.legend.icon')?></dt>
			<dd><?=pfb_text_html('reports.legend.title')?></dd>
		<dt><i class="fa-solid fa-info">&nbsp;</i></dt>
			<dd><?=pfb_text_html('reports.legend.lookup')?></dd>
		<dt><i class="fa-solid fa-route"></i></dt>
			<dd><?=pfb_text_html('reports.legend.simulator')?></dd>
		<dt><i class="fa-solid fa-plus"></i></dt>
			<dd><?=pfb_text_html('reports.legend.whitelist')?></dd>
		<dt><i class="fa-solid fa-plus-circle"></i></dt>
			<dd><?=pfb_text_html('reports.legend.whitelist_geoip')?></dd>
		<dt><i class="fa-solid fa-trash-can"></i></dt>
			<dd><?=pfb_text_html('reports.legend.whitelisted')?></dd>
		<dt><i class="fa-regular fa-trash-can"></i></dt>
			<dd><?=pfb_text_html('reports.legend.excluded')?></dd>
		<dt><i class="fa-solid fa-lock text-danger"></i></dt>
			<dd><?=pfb_text_html('reports.legend.locked')?></dd>
		<dt><i class="fa-solid fa-unlock"></i></dt>
			<dd><?=pfb_text_html('reports.legend.unlocked')?></dd>
	</dl>
</div>
</div>

<?php

elseif ($alert_summary):

// Print Statistics table/graphs
if (!$pfb['filterlogentries']):?>

<?php
$stats_progressive = in_array($alert_view, ['dnsbl_stat', 'dnsbl_reply_stat'], TRUE);
$stats = pfb_stats_definitions($alert_view, $stats_range);
$stats_payload = $stats_progressive ? NULL : [
	'total' => $alert_stats['count'][$alert_view] ?? NULL,
	'timeline' => $stats_timeline,
	'panels' => pfb_stats_panels($stats, $alert_stats[$alert_view], $stat_hidden, $pfbmaxtable, $local_hosts),
];
$stats_title = match ($alert_view) {
	'dnsbl_stat'		=> pfb_text_html('reports.stats.title.dnsbl'),
	'dnsbl_reply_stat'	=> pfb_text_html('reports.stats.title.dns_reply'),
	'ip_permit_stat'	=> pfb_text_html('reports.stats.title.ip_permit'),
	'ip_match_stat'		=> pfb_text_html('reports.stats.title.ip_match'),
	default			=> pfb_text_html('reports.stats.title.ip_block'),
};
$stats_config = [
	'texts' => [
		'close'		=> pfb_text('common.close'),
		'expired'	=> pfb_text('reports.stats.expired'),
		'failed'	=> pfb_text('reports.stats.failed'),
		'loaded'	=> pfb_text('reports.stats.loaded'),
		'loading'	=> pfb_text('reports.stats.loading'),
		'no_data'	=> pfb_text('reports.stats.no_data'),
		'no_events'	=> pfb_text('reports.stats.no_events'),
		'no_log'	=> pfb_text('reports.stats.no_log'),
		'timeline_x'	=> pfb_text('reports.stats.timeline.x', ['count' => '{count}']),
		'timeline_y'	=> pfb_text('reports.stats.timeline.y'),
		'zoom'		=> pfb_text('reports.stats.zoom', ['name' => '{name}']),
		'zoom_chart'	=> pfb_text('reports.stats.zoom_chart'),
	],
	'url' => $stats_progressive ? '/pfblockerng/pfblockerng_alerts.php?view=' . $alert_view . '&stats_data=1&range=' . $stats_range : NULL,
	'payload' => $stats_payload,
	'style' => $pfbchartstyle, 'color1' => $pfbchart1, 'color2' => $pfbchart2,
];
$stats_initial = [];
foreach ($stats_payload['panels'] ?? [] as $index => $panel) {
	$stats_initial[$panel['id']] = $panel['html'];
	$stats_config['payload']['panels'][$index]['html'] = '';
}
?>
<form action="/pfblockerng/pfblockerng_alerts.php" method="post" name="iform_stats" id="iform_stats" class="form-horizontal">
<?=pfb_js_asset('vendor/charts/d3.min.js', '/usr/local/www/pfblockerng/vendor/charts/d3.min.js')?>
<?=pfb_js_asset('vendor/charts/d3pie.min.js', '/usr/local/www/pfblockerng/vendor/charts/d3pie.min.js')?>
<?=pfb_js_asset('vendor/charts/nv.d3.min.js', '/usr/local/www/pfblockerng/vendor/charts/nv.d3.min.js')?>
<link href="vendor/charts/nv.d3.min.css" media="screen, projection" rel="stylesheet" type="text/css">
<div class="panel panel-default">
	<div class="panel-heading">
		<h2 class="panel-title"><?=$stats_title?>&emsp;<small><?=pfb_text_html('reports.stats.total')?>
			&emsp;[ <span id="Alert_Stats_Total"><?=$stats_progressive ? '…' : ($stats_payload['total'] ?? '—')?></span> ]</small>
		</h2>
	</div>
	<?php $stats_window = pfb_stats_window($stats_range, $stats_now, $stats_range === 'max' ? pfb_core_log($alert_log) : '', $stats_progressive ? 1 : 0); ?>
	<div class="panel-body">
<?php
$stats_range_group = new Form_Group(pfb_text('reports.stats.range'));
$stats_range_select = new Form_Select('range', NULL, $stats_range, $options_pfbchartcnt);
$stats_range_select->setAttribute('id', 'Alert_Stats_Range')
	->setAttribute('aria-label', pfb_text('reports.stats.range'))
	->setAttribute('autocomplete', 'off')
	->setWidth(4)
	->setHelp(pfb_text_html('reports.stats.range.help'));
$stats_range_group->add($stats_range_select);
print($stats_range_group);
$stats_window_text = $stats_window === NULL ? pfb_text_html('reports.stats.no_dates')
	: pfb_text_html('reports.stats.window', [], [
		'from' => '<time datetime="' . pfb_hsc(str_replace(' ', 'T', $stats_window[0])) . '">' . pfb_hsc(substr($stats_window[0], 0, 16)) . '</time>',
		'to' => '<time datetime="' . pfb_hsc(str_replace(' ', 'T', $stats_window[1])) . '">' . pfb_hsc(substr($stats_window[1], 0, 16)) . '</time>',
	]);
$stats_window_group = new Form_Group(pfb_text('reports.stats.showing'));
$stats_window_group->add(new Form_StaticText(NULL, '<span id="Alert_Stats_Window">' . $stats_window_text . '</span>'));
print($stats_window_group);
?>
	</div>
</div>
<?php if ($stats_progressive): ?>
<div id="Alert_Stats_Loading" aria-busy="true">
	<p id="Alert_Stats_Status" role="status"><?=pfb_text_html('reports.stats.loading')?></p>
	<button type="button" id="Alert_Stats_Retry" class="btn btn-default" hidden><?=pfb_text_html('reports.stats.retry')?></button>
</div>
<?php endif; ?>
<div class="panel-body">
<?php foreach ($stats as $stat_type => $stype):
	if (isset($stat_hidden[$stat_type]) || ($stat_type === 'ipasn' && $pfb['asn_reporting'] === 'disabled')) {
		continue;
	}
?>
<div class="panel panel-default" id="Alert_Stats_<?=$stat_type?>" style="display: inline-block; width: 100%;">
	<div class="panel-heading">
		<h2 class="panel-title">
			<?php if ($alertrefresh === PfbToggle::On): ?>
			<i class="fa-solid fa-pause-circle" id="PauseRefresh" title="<?=pfb_text_html('reports.refresh.pause')?>"></i>&nbsp;
			<?php endif; ?>
			<?=$stype[0]?>
			<span class="widget-heading-icon pull-right">
				<a data-toggle="collapse" href="#Alert_Stats_<?=$stat_type?>_panel-body" id="Alert_Stats_A_<?=$stat_type?>" aria-expanded="true">
					<i class="fa-solid fa-plus-circle"></i>
				</a>
			</span>
		</h2>
	</div>
	<div class="panel-body collapse in" id="Alert_Stats_<?=$stat_type?>_panel-body" style="overflow-x: auto;<?=$stats_progressive ? 'min-height: 390px;' : ''?>">
		<?=$stats_initial[$stat_type] ?? ''?>
	</div>
</div>
<?php endforeach; ?>
</div>
<script type="application/json" id="Alert_Stats_Config"><?=json_encode($stats_config, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE)?></script>
<script defer src="/pfblockerng/pfblockerng_stats.js?v=<?=pfb_file_mtime('/usr/local/www/pfblockerng/pfblockerng_stats.js')?>"></script>
</form>
	<?php endif;
endif;

// Refresh page every 60 secs
if ($alertrefresh === PfbToggle::On) {

	$pageview = '?';
	if ($pfb['filterlogentries']) {
		$pageview = '&';
	}

	if (!empty($alert_view) && $alert_view != 'alert') {
		$pageview .= "view={$alert_view}";
		if ($alert_summary) {
			$pageview .= "&range={$stats_range}";	// the validated option key: digits or 'max'
		}
	} else {
		$pageview = '';
	}

	// Refresh page with 'Filter options', if defined; issue #4510: a path on the host the browser already uses, never a URL built from the Host header
	$refresh = $pfb['filterlogentries'] ? '?refresh=' . urlencode(json_encode($filterfieldsarray)) : '';
	print ("<meta id=\"AlertRefresh\" content=\"60;url=/pfblockerng/pfblockerng_alerts.php{$refresh}{$pageview}\" />\n");
}

?>

<?php include('foot.inc');?>
<script type="text/javascript">
//<![CDATA[

// The texts of the dialogs, in the language of the page.
var texts = <?=json_encode([
	'cancel'	=> pfb_text('common.cancel'),
	'yes'		=> pfb_text('common.yes'),
	'no'		=> pfb_text('common.no'),
	'pause'		=> pfb_text('reports.refresh.pause'),
	'resume'	=> pfb_text('reports.refresh.resume'),
	'create_new'	=> pfb_text('reports.dialog.create_new', ['name' => '{name}']),
	'describe'	=> [
		'question'	=> pfb_text('reports.dialog.describe'),
		'dnsbl'		=> ['title' => pfb_text('reports.dialog.describe.whitelist.title'), 'prompt' => pfb_text('reports.dialog.describe.whitelist.prompt')],
		'ip'		=> ['title' => pfb_text('reports.dialog.describe.whitelist.title'), 'prompt' => pfb_text('reports.dialog.describe.whitelist.prompt')],
		'exempt'	=> ['title' => pfb_text('reports.dialog.describe.exempt.title'), 'prompt' => pfb_text('reports.dialog.describe.exempt.prompt')],
		'block'		=> ['title' => pfb_text('reports.dialog.describe.block.title'), 'prompt' => pfb_text('reports.dialog.describe.block.prompt')],
	],
	'select'	=> [
		'ip'		=> ['title' => pfb_text('reports.dialog.select.ip.title'), 'label' => pfb_text('reports.dialog.select.ip.label')],
		'exempt'	=> ['title' => pfb_text('reports.dialog.select.exempt.title'), 'label' => pfb_text('reports.dialog.select.exempt.label')],
		'dnsbl'		=> ['title' => pfb_text('reports.dialog.select.permit.title'), 'label' => pfb_text('reports.dialog.select.dnsbl.label')],
		'dns_reply'	=> ['title' => pfb_text('reports.dialog.select.deny.title'), 'label' => pfb_text('reports.dialog.select.dnsbl.label')],
	],
	'whitelist'	=> [
		'title'		=> pfb_text('reports.dialog.whitelist.title'),
		'question'	=> pfb_text('reports.dialog.whitelist.question', ['domain' => '{domain}']),
		'wildcard'	=> pfb_text('reports.dialog.whitelist.wildcard'),
		'only'		=> pfb_text('reports.dialog.whitelist.only'),
		'question_tld'	=> pfb_text('reports.dialog.whitelist.question_tld', ['domain' => '{domain}']),
		'exclude'	=> pfb_text('reports.dialog.whitelist.exclude'),
		'for_whom'	=> pfb_text('reports.dialog.whitelist.for_whom', ['domain' => '{domain}']),
		'policy'	=> pfb_text('reports.dialog.whitelist.policy', ['policy' => '{policy}']),
		'everyone'	=> pfb_text('reports.dialog.whitelist.everyone'),
	],
	'block'		=> [
		'title'		=> pfb_text('reports.dialog.block.title'),
		'question'	=> pfb_text('reports.dialog.block.question', ['domain' => '{domain}']),
		'wildcard'	=> pfb_text('reports.dialog.block.wildcard'),
		'only'		=> pfb_text('reports.dialog.block.only'),
	],
	'ip'		=> [
		'title'		=> pfb_text('reports.dialog.ip.title'),
		'question'	=> pfb_text('reports.dialog.ip.question'),
		'exempt'	=> pfb_text('reports.dialog.ip.exempt'),
		'whitelist'	=> pfb_text('reports.dialog.ip.whitelist'),
	],
], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE)?>;

function dnsbl_whitelist() {

	if (domain && table) {
		$('#addwhitelistdom').val('true');
		$('form').submit();
	}
}

function ip_whitelist() {

	if (ip && table) {
		$('#ip_white').val('true');
		$('form').submit();
	}
}

function dnsbl_customlist() {

	if (domain) {
		$('#dnsbl_add').val('true');
		$('form').submit();
	}
}

function ip_exempt() {

	if (ip && table) {
		$('#addexempt').val('true');
		$('form').submit();
	}
}

// The Custom Sources to choose from, by IP family to Exempt, or to Permit or Deny a domain, each with its note: none when only one fits.
var source_choices = <?=json_encode($pfb_source_choices, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE)?>;

// Asks for the Custom Source when several fit, then for a description.
function select_source(mode, field, choices) {

	$(field).val('');
	if (Object.keys(choices).length) {
		select_whitelist(mode, Object.keys(choices), choices);
	} else {
		add_description(mode);
	}
}

function add_description(mode) {

	var say = mode == 'dnsbl' || mode == 'ip' || mode == 'exempt' ? texts.describe[mode] : texts.describe.block;
	var finish = function() {
		if (mode == 'dnsbl') {
			dnsbl_whitelist();
		} else if (mode == 'ip') {
			ip_whitelist();
		} else if (mode == 'exempt') {
			ip_exempt();
		} else {
			dnsbl_customlist();
		}
	};
	var buttons = [];
	buttons.push({text: texts.yes, click: function() {
		$('#descr').val(prompt(say.prompt));
		$(this).dialog('close');
		finish();
	}});
	buttons.push({text: texts.no, click: function() {
		$(this).dialog('close');
		finish();
	}});
	buttons.push({text: texts.cancel, click: function() { $(this).dialog('close'); }});

	$('<div></div>').appendTo('body')
	.append($('<div></div>').append($('<h6></h6>').text(texts.describe.question)))
	.dialog({
		modal: true,
		autoOpen: true,
		resizable: false,
		closeOnEscape: true,
		width: 'auto',
		title: say.title,
		position: { my: 'top', at: 'top' },
		buttons: buttons
	}).css({'background-color': '#ffd700', 'color': '#000000'});
	$("div[role=dialog]").find('button').addClass('btn-info btn-xs');
}


function select_whitelist(mode, permit_list, notes) {

	notes = notes || <?=json_encode((object) $pfb_source_notes, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE)?>;
	var buttons = [];
	$.each(permit_list, function(index, val) {
		buttons.push({text: index + ') ' + (/^NEW_pfB_Whitelist_v[46]$/.test(val) ? texts.create_new.split('{name}').join(val.slice(4)) : val.replace(/:\+$/, '')) + (notes[val] ? ' ' + notes[val] : ''), click: function() {
								if (mode == 'ip') {
									$('#table').val(val);
								} else if (mode == 'exempt') {
									$('#exempt_list').val(val);
								} else if (mode == 'dnsbl') {
									$('#dnsbl_permitlist').val(val);
								} else {
									$('#dnsbl_customlist').val(val);
								}
								$(this).dialog('close');
								add_description(mode);
							}});
	});
	buttons.push({text: texts.cancel, click: function() { $(this).dialog('close'); }});

	var say = texts.select[mode];
	$('<div></div>').appendTo('body')
	.append($('<div></div>').append($('<h6></h6>').text(say.label)))
	.dialog({
		modal: true,
		autoOpen: true,
		resizable: false,
		closeOnEscape: true,
		width: 'auto',
		title: say.title,
		position: { my: 'top', at: 'top' },
		width: 750,
		buttons: buttons
	}).css({'background-color': '#ffd700', 'color': '#000000'});
	$("div[role=dialog]").find('button').addClass('btn-info btn-xs');
}

// text can carry a logged name: .text(), never markup.
function open_dialog(title, text, buttons) {

	$('<div></div>').appendTo('body')
	.append($('<div></div>').append($('<h6></h6>').text(text)))
	.dialog({
		modal: true,
		autoOpen: true,
		resizable: false,
		closeOnEscape: true,
		width: 'auto',
		title: title,
		position: { my: 'top', at: 'top' },
		buttons: buttons
	}).css({'background-color': '#ffd700', 'color': '#000000'});
	$("div[role=dialog]").find('button').addClass('btn-info btn-xs');
}

// Asks for whom a domain that the Group Policy blocked is allowed, then calls next: the policy alone, or everyone, which is Baseline.
function select_policy(policy, name, domain, next) {

	var choose = function(choice) {
		return function() {
			$('#dnsbl_policy').val(choice);
			$(this).dialog('close');
			next();
		};
	};
	open_dialog(texts.whitelist.title, texts.whitelist.for_whom.split('{domain}').join(domain), [
		{text: texts.whitelist.policy.split('{policy}').join(name), click: choose(policy)},
		{text: texts.whitelist.everyone, click: choose('everyone')},
		{text: texts.cancel, click: function() { $(this).dialog('close'); }}
	]);
}

// Operands of an action icon id `ACTION|operand|...`: split on '|', then each field's %25 and %7C decoded
// (pfb_alerts_id_token() writes them), so a '|' inside a logged name stays in its own field.
function pfb_alerts_id_operands(id) {
	return id.split('|').map(function(field) {
		return field.split('%25').map(function(part) {
			return part.split('%7C').join('|');
		}).join('%');
	});
}

function pfb_chg_filerfields_bkgd(field) {
	field.style.backgroundColor = field.value !== '' ? '#1976D2' : '';
	field.style.color = field.value !== '' ? 'white' : 'black';
}

// Issues #6743, #6831: a timer loads the page again, because a browser can keep the reload of a refresh tag that is gone.
var refresh_timer = null;

function start_refresh() {
	var tag = $('#AlertRefresh');
	if (tag.length) {
		var due = tag.attr('content').split(';url=');	// seconds, address
		refresh_timer = setTimeout(function() {
			// unlike location.replace(), a refresh tag keeps the scroll position
			$('<meta http-equiv="refresh">').attr('content', '0;url=' + due[1]).appendTo('head');
		}, due[0] * 1000);
		$('[id=PauseRefresh]').removeClass('fa-undo').addClass('fa-pause-circle').attr('title', texts.pause);
	}
}

function stop_refresh() {
	clearTimeout(refresh_timer);
	refresh_timer = null;
	$('[id=PauseRefresh]').removeClass('fa-pause-circle').addClass('fa-undo').attr('title', texts.resume);
}

events.push(function() {

	document.querySelectorAll('input[id^="filterlogentries_"], select[id^="filterlogentries_"]').forEach(function(field) {
		field.setAttribute('autocomplete', 'off');
		pfb_chg_filerfields_bkgd(field);
	});
	// Enter would press the first button of the form, which saves the settings.
	document.addEventListener('keydown', function(event) {
		if (event.key === 'Enter' && !event.isComposing && event.target.matches('input[id^="filterlogentries_"]')) {
			event.preventDefault();
			document.getElementById('filterlogentries_submit').click();
		}
	});
	['input', 'change'].forEach(function(type) {
		document.addEventListener(type, function(event) {
			if (event.target.matches('input[id^="filterlogentries_"], select[id^="filterlogentries_"]')) {
				pfb_chg_filerfields_bkgd(event.target);
			}
			if (event.target.closest('#alertsettings, #alertfilter')) {
				stop_refresh();
			}
		});
	});
	$('#alertsettings').on('show.bs.collapse', stop_refresh);

	start_refresh();

	// A click that leaves the page wins over a refresh that is due before the answer.
	$(window).on('beforeunload', function() {
		clearTimeout(refresh_timer);
	});

	// Pause Alert tab auto-refresh 
	$(document).on('click', '[id=PauseRefresh]', function() {
		if (refresh_timer) {
			stop_refresh();
		} else {
			start_refresh();
		}
	})

	// issue #1508: a reloaded page selects the default duration again, so a chosen one stops the auto-refresh
	$('#unlock_duration').on('change', stop_refresh);


	$('[id^=DNSBLWT]').click(function(event) {
		if (confirm(event.target.title)) {
			stop_refresh();
			var arr = pfb_alerts_id_operands(this.id);

			var DNSBLWT_Type = arr[1];	// add/delete/exclude
			$('#domain').val(arr[2]);	// Domain or IP
			if (typeof arr[2] === 'undefined') {
				return;
			}
			var blocktype = '';		// Types (DNSBL/TLD/DNSBL TLD)
			var say = texts.whitelist;
			var policy = DNSBLWT_Type.indexOf('delete') == 0 ? arr[4] : arr[5];	// the Group Policy of the row (issue #6111)
			$('#dnsbl_policy').val(policy || '');

			switch (DNSBLWT_Type) {
				case 'add':
					$('#table').val(arr[3]);	// Feed Name
					var blocktype = arr[4];
					break;
				case 'delete_domain':
				case 'delete_domainwildcard':
				case 'delete_exclusion':
				case 'delete_ip':
				case 'delete_ipwhitelist':
					if (DNSBLWT_Type == 'delete_ipwhitelist' || DNSBLWT_Type == 'delete_ip') {
						$('#table').val(arr[3]);
					}
					$('#entry_delete').val(DNSBLWT_Type);
					$('form').submit();
					return;
				case 'dnsbl_add':
					say = texts.block;
					blocktype = 'dnsbl';
					break;
				default:
					return;
			}

			// Each dialog starts from neither choice: a choice made in a dialog that was then cancelled never carries over.
			$('#dnsbl_wildcard').val('false');
			$('#dnsbl_exclude').val('false');

			var add = function() {
				if (DNSBLWT_Type == 'dnsbl_add') {
					select_source('dns_reply', '#dnsbl_customlist', source_choices.Deny);
				} else {
					select_source('dnsbl', '#dnsbl_permitlist', policy && $('#dnsbl_policy').val() == policy ? source_choices.policies[policy].choices : source_choices.Permit);
				}
			};
			var buttons = [];
			buttons.push({text: say.wildcard, click: function() {
					$('#dnsbl_wildcard').val('true');
					$(this).dialog('close');
					add();
				}});

			if (blocktype != 'TLD') {
				msg = say.question;
				buttons.push({text: say.only, click: function() {
							$(this).dialog('close');
							add();
						}});
			}
			else {
				msg = say.question_tld;
				buttons.push({text: say.exclude, click: function() {
							$('#dnsbl_exclude').val('true');
							$(this).dialog('close');
							add_description('dnsbl');
						}});
			}
			buttons.push({text: texts.cancel, click: function() { $(this).dialog('close'); }});

			var ask = function() {
				open_dialog(say.title, msg.split('{domain}').join(arr[2]), buttons);
			};
			if (policy && arr[6]) {
				select_policy(policy, source_choices.policies[policy].name, arr[2], ask);
			} else {
				ask();
			}
		}
	});

	$('[id^=PFBIPSUP]').click(function(event) {
		if (confirm(event.target.title)) {
			stop_refresh();
			var arr = pfb_alerts_id_operands(this.id);
			$('#ip').val(arr[2]);
			$('#table').val(arr[3]);

			var permit_list = arr.splice(4);
			var buttons = [];
			buttons.push({text: texts.ip.exempt, click: function() {
				$(this).dialog('close');
				select_source('exempt', '#exempt_list', source_choices[$('#ip').val().indexOf(':') >= 0 ? 6 : 4]);
			}});
			buttons.push({text: texts.ip.whitelist, click: function() {
				$(this).dialog('close');
				select_whitelist('ip', permit_list);
			}});
			buttons.push({text: texts.cancel, click: function() { $(this).dialog('close'); }});

			$('<div></div>').appendTo('body')
			.append($('<div></div>').append($('<h6></h6>').text(texts.ip.question)))
			.dialog({
				modal: true,
				autoOpen: true,
				resizable: false,
				closeOnEscape: true,
				width: 'auto',
				title: texts.ip.title,
				position: { my: 'top', at: 'top' },
				buttons: buttons
			}).css({'background-color': '#ffd700', 'color': '#000000'});
			$("div[role=dialog]").find('button').addClass('btn-info btn-xs');
		}
	});

	$('[id^=PFBIPWHITE]').click(function(event) {
		if (confirm(event.target.title)) {
			stop_refresh();
			var arr = pfb_alerts_id_operands(this.id);
			$('#ip').val(arr[1]);

			var permit_list = arr.splice(2);
			select_whitelist('ip', permit_list);
		}
	});

	$('[id^=DNSBL_ULCK]').click(function(event) {
		if (confirm(event.target.title)) {
			var arr = pfb_alerts_id_operands(this.id);
			$('#domain').val(arr[1]);
			$('#dnsbl_type').val(arr[2]);

			$('#dnsbl_remove').val('unlock');
			$('form').submit();
		}
	});

	$('[id^=DNSBL_LCK]').click(function(event) {
		if (confirm(event.target.title)) {
			var arr = pfb_alerts_id_operands(this.id);
			$('#domain').val(arr[1]);
			$('#dnsbl_type').val(arr[2]);

			$('#dnsbl_remove').val('lock');
			$('form').submit();
		}
	});

	$('[id^=DNSBL_RELCK]').click(function(event) {
		if (confirm(event.target.title)) {
			var arr = pfb_alerts_id_operands(this.id);
			$('#domain').val(arr[1]);
			$('#dnsbl_type').val(arr[2]);

			$('#dnsbl_remove').val('relock');
			$('form').submit();
		}
	});

	$('[id^=DNSBL_REULCK]').click(function(event) {
		if (confirm(event.target.title)) {
			var arr = pfb_alerts_id_operands(this.id);
			$('#domain').val(arr[1]);
			$('#dnsbl_type').val(arr[2]);

			$('#dnsbl_remove').val('reunlock');
			$('form').submit();
		}
	});

	$('[id^=IPULCK]').click(function(event) {
		if (confirm(event.target.title)) {
			var arr = pfb_alerts_id_operands(this.id);
			$('#ip').val(arr[1]);
			$('#table').val(arr[2]);

			$('#ip_remove').val('unlock');
			$('form').submit();
		}
	});

	$('[id^=IPLCK]').click(function(event) {
		if (confirm(event.target.title)) {
			var arr = pfb_alerts_id_operands(this.id);
			$('#ip').val(arr[1]);
			$('#table').val(arr[2]);

			$('#ip_remove').val('lock');
			$('form').submit();
		}
	});
});

//]]>
</script>
