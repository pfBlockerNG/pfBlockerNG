<?php
/*
 * pfblockerng_category_edit.php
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

require_once('util.inc');
require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

/**
 * Used by pfb_autocomplete_function() in pfBlockerNG.js: the ASNs which contain the given string of more than 2
 * characters, at most 20, searched by Core (issue #4453).
 */
if (isAjax() && !empty($_GET['term']) && is_string($_GET['term']) && (mb_strlen($_GET['term']) > 2)) {
	echo json_encode(pfb_asn_search($_GET['term']));
	exit;
}

global $group, $pfb;
pfb_global();

// issue #1875 step 2b: gate the CM6 live-highlight overlay for the custom-list field,
// same $pfb_syntaxhl_on idiom pfblockerng_dnsbl.php establishes at its line 38.
$pfb_syntaxhl_on = pfb_editor_enabled();

$rowdata	= array();
$rowid		= 0;
$id		= 0;
$action		= $gtype = $atype = $chg_state = '';
// issue #1496: unconditional -- read on save (752) and every GET render (940).
$input_errors	= array();
// issue #1496: default for the unconditional JS interpolation near the page bottom.
$geoip_isos	= '';

if (isset($_GET)) {
	if (isset($_GET['rowid']) && !empty($_GET['rowid'])) {
		$temp_value = pfb_filter($_GET['rowid'], PFB_FILTER_NUM);
		if (!empty($temp_value)) {
			$rowid = $temp_value ?: 0;
		}
	}
	if (isset($_GET['type']) && !empty($_GET['type'])) {
		$temp_value = pfb_filter($_GET['type'], PFB_FILTER_ALNUM, 'Category_edit');
		if (!empty($temp_value)) {
			$gtype = $temp_value;
		}
	}
	if (isset($_GET['act']) && !empty($_GET['act'])) {
		if ($_GET['act'] == 'add') {
			$action = 'add';
		} elseif ($_GET['act'] == 'addgroup') {
			$action = 'addgroup';
		} elseif ($_GET['act'] == 'link') {
			$action = 'link';	// issue #5692: the Feeds page's offer, which the user saves here
		}
	}
	if (isset($_GET['atype']) && !empty($_GET['atype']) && is_string($_GET['atype'])) {
		$raw_atype = $_GET['atype'];
		if (str_starts_with($raw_atype, 'Whitelist|')) {
			$atype = pfb_filter_whitelist_atype($raw_atype);
		} else {
			$temp_value = pfb_filter($raw_atype, PFB_FILTER_ATYPE, 'Category_edit');
			if (!empty($temp_value)) {
				$atype = $temp_value;
			}
		}
	}
}

if (isset($_POST)) {
	if (isset($_POST['id']) && !empty($_POST['id'])) {
		$temp_value = pfb_filter($_POST['id'], PFB_FILTER_NUM, 'Category_edit');
		if (!empty($temp_value)) {
			$id = $temp_value ?: 0;
		}
	}
	if (isset($_POST['rowid']) && !empty($_POST['rowid'])) {
		$temp_value = pfb_filter($_POST['rowid'], PFB_FILTER_NUM, 'Category_edit');
		if (!empty($temp_value)) {
			$rowid = $temp_value ?: 0;
		}
	}
	if (isset($_POST['type']) && !empty($_POST['type'])) {
		$temp_value = pfb_filter($_POST['type'], PFB_FILTER_ALNUM, 'Category_edit');
		if (!empty($temp_value)) {
			$gtype = $temp_value;
		}
	}
	if (isset($_POST['act']) && !empty($_POST['act'])) {
		if ($_POST['act'] == 'add') {
			$action = 'add';
		} elseif ($_POST['act'] == 'addgroup') {
			$action = 'addgroup';
		}
	}
	if (isset($_POST['atype']) && !empty($_POST['atype']) && is_string($_POST['atype'])) {
		$raw_atype = $_POST['atype'];
		if (str_starts_with($raw_atype, 'Whitelist|')) {
			$atype = pfb_filter_whitelist_atype($raw_atype);
		} else {
			$temp_value = pfb_filter($raw_atype, PFB_FILTER_ATYPE, 'Category_edit');
			if (!empty($temp_value)) {
				$atype = $temp_value;
			}
		}
	}
	if (isset($_POST['chgstate']) && $_POST['chgstate'] == 'Enable All') {
		$chg_state = TRUE;
	}
}

// Define variables for page
// Default the per-type variables so they are defined even when $gtype is empty (the
// switch below, which sets them for every type, runs only inside this guard).
// Behaviour-preserving: an undefined value already read as '' / the all-FALSE tab set.
$conf_type	= '';
$type		= '';
$suffix		= '';
$active		= array('ip' => FALSE, 'ipv4' => FALSE, 'ipv6' => FALSE, 'dnsbl' => FALSE);
if (!empty($gtype)) {

	switch ($gtype) {
		case 'ipv4':
			$type		= 'IPv4';
			$conf_type	= 'pfblockernglistsv4';
			$suffix		= '_v4';
			$active		= array('ip' => TRUE, 'ipv4' => TRUE, 'ipv6' => FALSE, 'dnsbl' => FALSE);
			break;
		case 'ipv6':
			$type		= 'IPv6';
			$conf_type	= 'pfblockernglistsv6';
			$suffix		= '_v6';
			$active		= array('ip' => TRUE, 'ipv4' => FALSE, 'ipv6' => TRUE, 'dnsbl' => FALSE);
			break;
		case 'dnsbl':
		default:
			$gtype		= 'dnsbl';
			$type		= 'DNSBL';
			$conf_type	= 'pfblockerngdnsbl';
			$suffix		= '';
			$active		= array('ip' => FALSE, 'ipv4' => FALSE, 'ipv6' =>FALSE, 'dnsbl' => TRUE);
			break;
	}
}

if (($action == 'add' || $action == 'addgroup') && !empty($atype) && !isset($_POST['save'])) {

	$pfb_found	= FALSE;
	$all_group	= array();
	// issue #1496: reads at 275-284/319-321 when a stale-atype add/addgroup
	// (bookmarked link after a catalog change) finds no matching feed/alias below.
	$a_aliasname	= $a_description = $a_cron = '';
	$a_feed		= array();

	$rowdata	= PfbConfig::readSection("installedpackages/{$conf_type}/config");

	$feed_info = convert_feeds_json();			// Load/convert Feeds (w/alternative aliasname(s), if user-configured
	if (is_array($feed_info) &&
	    !str_starts_with($atype, 'Whitelist')) {
		foreach ($feed_info as $ftype => $info) {

			if (empty($info) || $gtype != $ftype) {
				continue;
			}

			foreach ($info as $aliasname => $data) {

				if (!isset($data['feeds'])) {
					continue;
				}

				foreach ($data['feeds'] as $feed) {

					// If an alternate URL is defined, add applicable URL
					if (isset($feed['alternate'])) {
						// foreign key: pfblockerngglobal/feed_alt_* are dynamic alternate-URL keys, not in registry
						$selected = config_get_path('installedpackages/pfblockerngglobal/feed_alt_' . strtolower($feed['header']), '');
						$selected = str_replace('alt_', '', $selected);

						if ($feed['header'] != $selected) {
							foreach ($feed['alternate'] as $alt) {
								if ($alt['header'] == $selected) {
									$feed = $alt;	// with its own use of a credential set, or none
								}
							}
						}
					}

					if ($action == 'add' && $atype == $feed['header']) {

						// Find rowid
						if (!empty($rowdata)) {
							foreach ($rowdata as $rowid => $row) {
								if ($row['aliasname'] == $aliasname) {
									$pfb_found	= TRUE;
									$a_feed		= $feed;
									break 4;
								}
							}
						}

						// No existing Alias found (add single feed to new Alias)
						$a_aliasname	= $aliasname;
						$a_description	= $data['description'];
						$a_cron		= $data['cron'];
						$a_feed		= $feed;
					}
					elseif ($action == 'addgroup' && $atype == $aliasname) {

						$a_aliasname	= $aliasname;
						$a_description	= $data['description'];
						$a_cron		= $data['cron'];

						$all_group[] = pfb_catalog_feed_row($feed);
					}
				}
			}
		}
	}

	// issue #5692: the Feeds page may have been drawn from another catalog than the one in use now
	if (!$pfb_found && $a_aliasname === '' && !str_starts_with($atype, 'Whitelist')) {
		$input_errors[] = sprintf(gettext('[ %s ] is no longer in the feeds catalog, so nothing is filled in. Open the Feeds page again.'), htmlspecialchars($atype));
		$rowid = max(count($rowdata) - 1, 0);	// so that the empty form is a new group's, not a stored one's
	}

	if ($action == 'add') {

		// If not found, create new Alias/Group
		if (!$pfb_found) {

			if (isset($rowdata[0]) && !empty($rowdata[0])) {
				$rowid++;		// Create new row
			}
			$rowdata[$rowid]['aliasname']	= $a_aliasname;
			$rowdata[$rowid]['description']	= $a_description;
			$rowdata[$rowid]['cron']	= $a_cron;
		}
		if (!is_array($rowdata[$rowid]['row'] ?? NULL)) {
			$rowdata[$rowid]['row'] = array();
		}
		$rowdata[$rowid] = pfb_feed_group_scripts($rowdata[$rowid]);	// before the new feed, which has its own or none
		$rowdata[$rowid]['row'][] = pfb_catalog_feed_row($a_feed);
	}
	elseif ($action == 'addgroup') {
		$rowid = count($rowdata);

		// Create new IP Whitelist Alias via Reports Tab
		if (str_starts_with($atype, 'Whitelist')) {
			$rowdata[$rowid]['aliasname']	= 'Whitelist';
			$rowdata[$rowid]['description']	= 'pfBlockerNG Whitelist';
			$rowdata[$rowid]['cron']	= 'EveryDay';
			$rowdata[$rowid]['action']	= 'Permit_Outbound';

			// Extract Whitelisted IP and Description.
			// $atype was already validated field-by-field at the input gate
			// (pfb_filter_whitelist_atype): IP via PFB_FILTER_IP and description
			// via PFB_FILTER_HTML. Re-filtering would double-escape HTML entities.
			$data    = explode('|', $atype, 3);
			$data[2] = $data[2] ?? '';

			if (empty(pfb_filter($data[1], PFB_FILTER_IP, 'Category_edit addgroup'))) {
				$savemsg = 'Cannot create new IP Whitelist! Invalid data!';
				header("Location: /pfblockerng/pfblockerng_category_edit.php?type={$gtype}&rowid={$rowid}&savemsg=" . urlencode($savemsg));
				exit;
			}

			if (!empty($data[2])) {
				$custom_line = "{$data[1]} # {$data[2]}";
			} else {
				$custom_line = "{$data[1]}";
			}
			$rowdata[$rowid]['custom'] = pfb_text_area_encode("{$custom_line}");
		}

		// Create new Alias via Feeds Tab
		else {
			$rowdata[$rowid]['aliasname']	= $a_aliasname;
			$rowdata[$rowid]['description']	= $a_description;
			$rowdata[$rowid]['cron']	= $a_cron;
			$rowdata[$rowid]['row']		= $all_group;
		}
	}
}

// issue #5692: the feed of this group that has the address, or a former one, of the catalog feed $atype takes its source from the catalog
if ($action == 'link' && !isset($_POST['save'])) {
	$rowdata = PfbConfig::readSection("installedpackages/{$conf_type}/config");
	$pfb_link_feed = pfb_catalog_feeds($gtype)[$atype] ?? NULL;
	$pfb_link_rows = $pfb_link_feed === NULL || !is_array($rowdata[$rowid]['row'] ?? NULL) ? array()
		: array_filter($rowdata[$rowid]['row'], static fn(mixed $row): bool => is_array($row) && pfb_catalog_row_offer($row, $pfb_link_feed));
	if ($pfb_link_rows === array()) {
		$input_errors[] = sprintf(gettext('No feed of this group can be linked to [ %s ] of the feeds catalog. Open the Feeds page again.'), htmlspecialchars($atype));
	} else {
		$rowdata[$rowid] = pfb_feed_group_scripts($rowdata[$rowid]);
		$pfb_link_key = array_key_first($pfb_link_rows);
		$rowdata[$rowid]['row'][$pfb_link_key] = pfb_catalog_row_link($rowdata[$rowid]['row'][$pfb_link_key], $pfb_link_feed);
		$savemsg = sprintf(gettext('[ %s ] now takes its address and credentials from the feeds catalog. Save the group to keep this.'), htmlspecialchars((string) ($rowdata[$rowid]['row'][$pfb_link_key]['header'] ?? '')));
		if (($pfb_link_rows[$pfb_link_key]['script_pre'] ?? '') === '' && ($pfb_link_feed['script'] ?? '') !== ''
		    && ($rowdata[$rowid]['row'][$pfb_link_key]['catalog_script'] ?? '') === 'on') {
			$savemsg .= ' ' . sprintf(gettext('It also runs the pre-process script of the catalog: %s.'), htmlspecialchars($pfb_link_feed['script']));
		}
	}
}

// Catalog links prepopulate $rowdata; only persisted rows are existing groups.
// issue #3288: a fresh row (never persisted) always gets 'default', regardless
// of legacy state. $pfb_row_is_fresh feeds the render block below, which
// resolves an EXISTING row's stored choice via the legacy-aware normalizer.
$pfb_row_is_fresh = ($gtype == 'dnsbl' && config_get_path("installedpackages/{$conf_type}/config/{$rowid}") === NULL);
$pfb_logging_default = $pfb_row_is_fresh ? 'default' : 'disabled_log';	// issue #4053: never the retired VIP marker

$pgtype = 'IP';
$pg_url = '/pfblockerng/pfblockerng_ip.php';

if ($gtype == 'dnsbl') {
	$pgtype = 'DNS';
	$pg_url = '/pfblockerng/pfblockerng_dns_general.php';
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext($pgtype), gettext($gtype == 'dnsbl' ? 'DNSBL Groups' : $type));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', "{$pg_url}", '@self');
$shortcut_section = 'pfblockerng';

include_once('head.inc');

// Select field options

// Collect pre/post processing scripts
$list_prefix = ($gtype == 'ipv4' || $gtype == 'ipv6') ? 'ip' : 'dnsbl';
// issue #4454: the scripts Core keeps, its built-ins and the admin's, and the ones the group's feeds have; issue #5136: posted, or selected above
$pfb_script_row = PfbConfig::readSection("installedpackages/{$conf_type}/config")[$rowid] ?? [];
$pfb_catalog_feeds = pfb_catalog_feeds($gtype);
$_POST = pfb_catalog_feed_post($_POST, $pfb_catalog_feeds);	// issue #5692: before anything reads the posted source and scripts
$pfb_script_rows = is_array($rowdata[$rowid]['row'] ?? NULL) ? $rowdata[$rowid]['row'] : [];
$pfb_script_options = pfb_list_script_options($list_prefix, pfb_list_scripts_core(), is_array($pfb_script_row) ? $pfb_script_row : [],
    array_merge(array_column($pfb_script_rows, 'script_pre'),
	array_filter($_POST, static fn(int|string $key): bool => str_starts_with((string) $key, 'script_pre-'), ARRAY_FILTER_USE_KEY)));

$options_format			= '';
if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$options_format		= [	'auto' => 'Auto', 'geoip' => 'Country', 'regex' => 'Regex', 'whois' => 'Whois', 'asn' => 'ASN', 'rsync' => 'RSync' ];
} elseif ($gtype == 'dnsbl') {
	$options_format		= [	'auto' => 'Auto', 'rsync' => 'RSync' ];
}

$options_state			= [	'Enabled' => 'ON', 'Disabled' => 'OFF', 'Hold' => 'HOLD', 'Flex' => 'FLEX' ];

if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$options_action		= [	'Disabled' => 'Disabled', 'Deny_Inbound' => 'Deny Inbound', 'Deny_Outbound' => 'Deny Outbound',
					'Deny_Both' => 'Deny Both', 'Permit_Inbound' => 'Permit Inbound', 'Permit_Outbound' => 'Permit Outbound',
					'Permit_Both' => 'Permit Both', 'Match_Inbound' => 'Match Inbound', 'Match_Outbound' => 'Match Outbound',
					'Match_Both' => 'Match Both', 'Alias_Deny' => 'Alias Deny', 'Alias_Permit' => 'Alias Permit',
					'Alias_Match' => 'Alias Match', 'Alias_Native' => 'Alias Native' ];
} else {
	$options_action		= [	'Disabled' => 'Disabled', 'unbound' => 'Enable' ];
}

$options_cron			= [	'Never' => 'Never', '01hour' => 'Every hour', '02hours' => 'Every 2 hours', '03hours' => 'Every 3 hours',
					'04hours' => 'Every 4 hours', '06hours' => 'Every 6 hours', '08hours' => 'Every 8 hours',
					'12hours' => 'Every 12 hours', 'EveryDay' => 'Once a day', 'Weekly' => 'Weekly' ];

$options_schedule_weekday = [	'1' => 'Monday', '2' => 'Tuesday', '3' => 'Wednesday', '4' => 'Thursday', '5' => 'Friday', '6' => 'Saturday', '7' => 'Sunday' ];
$options_schedule_hour = array_combine(array_map('strval', range(0, 23)), range(0, 23));
$options_schedule_minute = [ '0' => '00', '15' => '15', '30' => '30', '45' => '45' ];
$pfb_schedule_general = [
	'pfb_schedule_weekday' => (string) PfbConfig::read('gen/pfb_schedule_weekday'),
	'pfb_schedule_hour' => (string) PfbConfig::read('gen/pfb_schedule_hour'),
	'pfb_schedule_minute' => (string) PfbConfig::read('gen/pfb_schedule_minute'),
];
$options_sort			= [	'sort' => 'Enable auto-sort', 'no-sort' => 'Disable auto-sort' ];
$options_aliaslog		= [	'enabled' => 'Enabled', 'disabled' => 'Disabled' ];
$options_stateremoval		= [	'enabled' => 'Enabled', 'disabled' => 'Disabled' ];

// Collect all pfSense 'Port' + address-bearing Aliases
// foreign section: aliases/alias is a pfSense core section, not in registry
$pfb_ac_lists			= pfb_alias_autocomplete_lists(config_get_path('aliases/alias', []));
$ports_list			= implode(',', array_keys($pfb_ac_lists['ports']));
$networks_list			= implode(',', array_keys($pfb_ac_lists['networks']));

$options_autoproto_in		= $options_autoproto_out	= get_ipprotocols();
$options_agateway_in		= $options_agateway_out		= pfb_get_gateways($pfb_script_row['agateway_in'] ?? '', $pfb_script_row['agateway_out'] ?? '');

$options_order			= [ 'default' => 'Default', 'primary' => 'Primary' ];

$options_logging	= ['default' => 'Default'] + pfb_dnsbl_mechanism_labels();

// Per-row action for DNSBL feeds: Deny (block, default) or Permit (allow list — overrides block feeds).
$options_row_action	= [ 'Deny' => 'Deny', 'Permit' => 'Permit' ];

$options_suppression_cidr	= [ 'Disabled' => 'Disabled' ] + array_combine(range(1, 17, 1), range(1, 17, 1));

$interfaces_list		= get_configured_interface_list_by_realif();
$src_interfaces			= array('lo0' => 'Localhost');

foreach ($interfaces_list as $key => $value) {
	$src_interfaces		= array_merge(array($key => convert_friendly_interface_to_friendly_descr($interfaces_list[$key])), $src_interfaces);
}
$options_srcint			= array_merge(array('' => 'Default'), $src_interfaces);
// The stored interface stays an option when it is gone, so that a save does not replace it with 'Default' (issue #5979)
$pfb_srcint			= $pfb_script_row['srcint'] ?? '';
$options_srcint[$pfb_srcint]	??= sprintf(gettext('%s (not available)'), $pfb_srcint);


// Validate input fields
if ($_POST && isset($_POST['save'])) {

	$pconfig = $_POST + ['aliasname_loaded' => ''];	// issue #3955: a form posted without its loaded name shows none again
	$line = 1;
	// issue #1496: $input_errors is now unconditionally initialised top-of-file
	// (array()); the old unset() here would have undone that. Nothing appends to
	// it before this point, so no reset is needed.
	if (isset($savemsg)) {
		unset($savemsg);
	}
	if (isset($_REQUEST['savemsg'])) {
		unset($_REQUEST['savemsg']);
	}

	// issue #1106: reject an array-valued field ('aliasname[]=x') before any string
	// sink below TypeErrors on it. Every field is scalar in normal use; no field is exempt.
	// Runs before the #1723 sanitize prologue below (which itself string-casts every
	// target field) and before the select-options coercion below (srcint, a
	// #1723 target field, is ALSO a select_options entry, so the sanitize prologue
	// must run before that coercion too, not just before the free-text-specific checks).
	foreach ($_POST as $pfb_post_key => $pfb_post_value) {
		if (!is_scalar($pfb_post_value)) {
			$input_errors[] = gettext('Invalid value submitted for field:') . ' ' . htmlspecialchars((string) $pfb_post_key);
			$_POST[$pfb_post_key] = '';
		}
	}

	// Rowhelper field names become config path segments in the persist loop.
	// Keep only the columns this tab renders, on a canonical numeric row.
	$pfb_row_columns = ($gtype == 'dnsbl') ? 'format|state|url|header|action' : 'format|state|url|header';
	$pfb_row_columns .= '|' . implode('|', array_merge(PFB_FEED_CREDENTIAL_CELLS, PFB_FEED_SCRIPT_CELLS, PFB_FEED_CATALOG_CELLS));
	foreach (array_keys($_POST) as $pfb_post_key) {
		if (str_contains((string) $pfb_post_key, '-') &&
		    !preg_match('/^(?:' . $pfb_row_columns . ')-(?:0|[1-9]\d*)$/D', (string) $pfb_post_key)) {
			$input_errors[] = gettext('Invalid field submitted:') . ' ' . htmlspecialchars((string) $pfb_post_key);
			unset($_POST[$pfb_post_key]);
		}
	}

	// issue #1723: sanitize at ingestion -- first step, before any evaluation
	// (trims stray whitespace that would otherwise false-trip the \W reject
	// below; strips control chars).
	foreach (array('aliasname', 'description', 'srcint',
			'aliasports_in', 'aliasports_out', 'aliasaddr_in', 'aliasaddr_out') as $pfb_text_field) {
		$_POST[$pfb_text_field] = pfb_sanitize_text((string) ($_POST[$pfb_text_field] ?? ''));
	}
	$_POST['custom'] = pfb_sanitize_text_area((string) ($_POST['custom'] ?? ''));

	// issue #1737: rowhelper header-N/url-N single-line columns sanitize at
	// ingestion too, so the validation loop below and the persist state-loop
	// see the same bytes (previously sanitized only at persist, after
	// validation already ran on the raw value).
	foreach ($_POST as $pfb_post_key => $pfb_post_value) {
		if (preg_match('/^(?:header|url|' . implode('|', PFB_FEED_CREDENTIAL_CELLS) . ')-/', (string) $pfb_post_key)) {
			$_POST[$pfb_post_key] = pfb_sanitize_text((string) $pfb_post_value);
		}
		// issue #4472: a non-ASN source is stored with the &amp; layers 3.1.0_14 added decoded (an ASN source is escaped at persist).
		if (str_starts_with((string) $pfb_post_key, 'url-')) {
			$pfb_post_format = $_POST['format-' . substr((string) $pfb_post_key, 4)] ?? '';
			$_POST[$pfb_post_key] = pfb_feed_url_unescape($_POST[$pfb_post_key], is_string($pfb_post_format) ? $pfb_post_format : '');
		}
	}

	$pfb_schedule_context = get_defined_vars();
	$pfb_schedule_conf_type = (string) ($pfb_schedule_context['conf_type'] ?? '');
	$pfb_schedule_row_id = (string) ($pfb_schedule_context['rowid'] ?? '0');
	$pfb_schedule_stored = config_get_path(
		'installedpackages/' . $pfb_schedule_conf_type . '/config/' . $pfb_schedule_row_id,
		[]
	);
	$pfb_schedule_active_rows = FALSE;
	foreach ($_POST as $pfb_schedule_key => $pfb_schedule_value) {
		if (str_starts_with((string) $pfb_schedule_key, 'url-')
			&& !empty($pfb_schedule_value)
			&& ($_POST['state-' . substr((string) $pfb_schedule_key, 4)] ?? '') !== 'Disabled') {
			$pfb_schedule_active_rows = TRUE;
			break;
		}
	}
	$pfb_schedule_general_input = is_array($pfb_schedule_context['pfb_schedule_general'] ?? NULL)
		? $pfb_schedule_context['pfb_schedule_general']
		: [
			'pfb_schedule_weekday' => '7',
			'pfb_schedule_hour' => '0',
			'pfb_schedule_minute' => '0',
		];
	$pfb_schedule_result = pfb_category_schedule_validate(
		$_POST,
		is_array($pfb_schedule_stored) ? $pfb_schedule_stored : [],
		$pfb_schedule_general_input,
		(string) ($_POST['cron'] ?? 'Never'),
		(string) ($_POST['action'] ?? 'Disabled'),
		$pfb_schedule_active_rows
	);
	$input_errors = array_merge($input_errors, $pfb_schedule_result['errors']);
	if ($pfb_schedule_result['errors'] === []) {
		$_POST = array_merge($_POST, $pfb_schedule_result['values']);
	}

	// Validate Select field options
	$select_options = array(	'action'		=> 'Disabled',
					'cron'			=> 'Never',
					'sort'			=> 'sort',
					'aliaslog'		=> 'enabled',
					'stateremoval'		=> 'enabled',
					'autoproto_in'		=> 'any',
					'autoproto_out'		=> 'any',
					'agateway_in'		=> 'default',
					'agateway_out'		=> 'default',
					'order'			=> 'default',
					'logging'		=> $pfb_logging_default,
					'suppression_cidr'	=> 'Disabled',
					'srcint'		=> ''
					);

	$input_errors = array_merge($input_errors, pfb_feed_script_errors($_POST, $pfb_script_options));	// issue #5976
	// issue #5832. A form that is not of the group at its row now is refused below (issue #3955).
	$pfb_headers_seen = ($_POST['aliasname_loaded'] ?? NULL) === config_get_path("installedpackages/{$conf_type}/config/{$rowid}/aliasname", '')
		? pfb_feed_headers_elsewhere($conf_type, (int) $rowid) : array();

	foreach ($select_options as $s_option => $s_default) {
		if (!isset($_POST[$s_option])) {
			// do nothing
		}
		elseif (is_array($_POST[$s_option])) {
			$_POST[$s_option] = $s_default;
		}
		elseif (is_array(${"options_$s_option"}) && !array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
			$_POST[$s_option] = $s_default;
		}
	}

	if (empty($_POST['aliasname'])) {
		$input_errors[] = 'Info: Name field must be defined.';
	}

	if (preg_match("/\W/", $_POST['aliasname'])) {
		$input_errors[] = 'Info: Name field cannot contain spaces, special or international characters.';
	}

	// IPv4/6 Aliasnames cannot exceed 31 characters in PF. ( pfB_ + aliasname + _v? )
	if ($gtype == 'ipv4' || $gtype == 'ipv6') {
		$len_post = strlen($_POST['aliasname']);
		if ($len_post > 24) {
			$input_errors[] = "Info: Name field cannot exceed 24 characters. [ {$len_post} characters submitted. ]";
		}
		// issue #4593: refuse a reserved name for a new group or a rename; a group stored under one before the rule keeps saving.
		// The exemption is the loaded group's: the locked #3955 check below confirms the row still holds it.
		$pfb_name_reserved = $_POST['aliasname'] === ($_POST['aliasname_loaded'] ?? NULL) ? '' : pfb_ip_group_name_reserved_error($_POST['aliasname']);
		if ($pfb_name_reserved !== '') {
			$input_errors[] = "Info: {$pfb_name_reserved}";
		}
	}

	// Validate CIDR Limit
	if ($gtype == 'ipv4') {
		if ($_POST['suppression_cidr'] != 'Disabled' && !ctype_digit($_POST['suppression_cidr'])) {
			$input_errors[] = 'Advanced Settings - Suppression CIDR Limit invalid';
		}
	}

	foreach ($_POST as $key => $value) {

		// Validate URL and Header field when a List is enabled
		if (strpos($key, 'state-') !== FALSE) {
			$k_field	= explode('-', $key);
			$key_1		= htmlspecialchars($k_field[1]);
			if ($value != 'Disabled') {
				$_POST["url-{$key_1}"] ??= '';	// issue #4510: an enabled row posted without its source has an empty one, which aborts the save
			}

			if ($value != 'Disabled' && empty($_POST["url-{$key_1}"])) {
				$input_errors[] = "{$type} Source Definitions, Line {$line}: Source field must be defined.";
			}

			if ($value != 'Disabled' && empty($_POST["header-{$key_1}"])) {
				$input_errors[] = "{$type} Source Definitions, Line {$line}: Header field must be defined.";
			}

			if (!empty($_POST["header-{$key_1}"]) && preg_match("/\W/", $_POST["header-{$key_1}"])) {
				$input_errors[] = "{$type} Source Definitions, Line {$line}: "
							. "Header field cannot contain spaces, special or international characters.";
			}

			// issue #1270: reserved regardless of row state -- a Disabled row's raw header still
			// reaches disk unvalidated via config import/HA-sync (pfb_normalize_row_header()).
			if (!empty($_POST["header-{$key_1}"])) {
				$pfb_header_reserved = pfb_header_reserved_error($_POST["header-{$key_1}"]);
				if ($pfb_header_reserved !== '') {
					$input_errors[] = "{$type} Source Definitions, Line {$line}: {$pfb_header_reserved}";
				}

				// issue #5823: a header names the feed's file, so Core runs one feed for each header (of the type: issue #5832)
				if (isset($pfb_headers_seen[$_POST["header-{$key_1}"]])) {
					$input_errors[] = "{$type} Source Definitions, Line {$line}: "
								. "Header field [ " . htmlspecialchars($_POST["header-{$key_1}"]) . " ] is already used by another feed of "
								. htmlspecialchars($pfb_headers_seen[$_POST["header-{$key_1}"]]) . ".";
				}
				$pfb_headers_seen[$_POST["header-{$key_1}"]] = 'this group';
			}

			foreach (pfb_feed_credential_errors(pfb_feed_posted_row($_POST, $key_1)) as $pfb_credential_error) {
				$input_errors[] = "{$type} Source Definitions, Line {$line}: " . htmlspecialchars($pfb_credential_error);
			}

			if ($value != 'Disabled' && strpos($_POST["url-{$key_1}"], '_API_KEY_') !== FALSE) {
				$input_errors[] = "{$type} Source Definitions, Line {$line}: "
							. "API key not defined! Add your subscripton API Key to the Source field URL or disable/remove feed.";
			}

			// issue #1104: reject control chars + HTML-breakout <>" in url-N for
			// every format -- geoip/asn gate only a PREFIX below, leaving this the sole gate.
			// issue #1270: non-empty-gated (not state-gated) -- a Disabled row's raw url still
			// persists unvalidated.
			if (!empty($_POST["url-{$key_1}"]) && preg_match('/[\p{C}<>"]/u', $_POST["url-{$key_1}"]) !== 0) {
				$input_errors[] = "{$type} Source Definitions, Line {$line}: "
							. "Source field contains a disallowed character (control character or < > \")!";
			}

			// issue #4510: the source is one Core's download accepts, by Core's own check
			if ($value != 'Disabled' && !empty($_POST["url-{$key_1}"]) && in_array($_POST["format-{$key_1}"], array( 'auto', 'regex', 'rsync' ))) {
				$pfb_refusal = pfb_feed_url_core_refusal($_POST["url-{$key_1}"], $_POST["format-{$key_1}"]);
				if ($pfb_refusal !== NULL) {
					$input_errors[] = "{$type} Source Definitions, Line {$line}: {$pfb_refusal}";
				}
			}

			// issue #6124: a country is on or off, and one new to the group is one of the GeoIP data
			if ($value != 'Disabled' && $_POST["format-{$key_1}"] == 'geoip' && $gtype != 'dnsbl') {
				$_POST["state-{$key_1}"] = 'Enabled';
				$pfb_isos ??= pfb_geoip_isos();
				$pfb_refusal = pfb_geoip_source_refusal((string) $_POST["url-{$key_1}"], (array) config_get_path("installedpackages/{$conf_type}/config/{$rowid}/row", []), $pfb_isos);
				if ($pfb_refusal !== NULL) {
					$input_errors[] = "{$type} Source Definitions, Line {$line}: " . htmlspecialchars($pfb_refusal);
				}
			}

			if ($value != 'Disabled' && $_POST["format-{$key_1}"] == 'asn') {
				$k_validate = strstr($_POST["url-{$key_1}"], ' ', TRUE); 
				if (empty(pfb_filter($k_validate, PFB_FILTER_ALNUM, 'Category_edit'))) {
					$input_errors[] = "{$type} Source Definitions, Line {$line}: "
							. "Invalid ASN entry!";
				}
			}

			if ($value != 'Disabled' && $_POST["format-{$key_1}"] == 'whois') {
				if (empty(pfb_filter($_POST["url-{$key_1}"], PFB_FILTER_DOMAIN, 'Category_edit'))) {
					$input_errors[] = "{$type} Source Definitions, Line {$line}: "
							. "Invalid Domain Name (Whois format)";
				}
			}

			$line++;
		}

		// Validate MaxMind credentials
		if ($value == 'geoip' && strpos($key, 'format-') !== FALSE) {
			$mmsg = pfb_maxmind_credential_notice($pfb['maxmind_key'], $pfb['maxmind_account']);
			if ($mmsg !== '') {
				$input_errors[] = "{$type} Source Definitions, Line {$line}: " . $mmsg;
			}
		}
	}


	// Validate Adv. firewall rule settings (issue #356/#636: per-field alias-type check).
	// Existence + type are resolved from the configuration (pfb_alias_type), NOT is_alias()
	// (empty $aliastable cache here) nor alias_get_type() (reserved system tables would
	// wrongly pass) — see pfb_adv_alias_field_errors().
	// Append (not array_merge): keeps $input_errors as a flat, growing list --
	// this loop's errors must not clobber ones already recorded above.
	foreach (pfb_adv_alias_field_errors($_POST) as $pfb_alias_error) {
		$input_errors[] = $pfb_alias_error;
	}

	// Validate Adv. firewall rule 'Protocol' setting
	if (!empty($_POST['autoports_in']) || !empty($_POST['autoaddr_in'])) {
		if (empty($_POST['autoproto_in']) || $_POST['autoproto_in'] == 'any') {
			$input_errors[] = "Settings: Protocol setting cannot be set to 'Any' with Advanced Inbound firewall rule settings.";
		}
	}
	if (!empty($_POST['autoports_out']) || !empty($_POST['autoaddr_out'])) {
		if (empty($_POST['autoproto_out']) || $_POST['autoproto_out'] == 'any') {
			$input_errors[] = "Settings: Protocol setting cannot be set to 'Any' with Advanced Outbound firewall rule settings.";
		}
	}

	// Force 'Alias Native' setting to any Alias with 'Advanced Inbound/Outbound -Invert src/dst' settings.
	// This will bypass Deduplication and Reputation features.
	if ($_POST['action'] != 'Disabled') {
		if ($_POST['autoaddrnot_in'] == 'on' && $_POST['action'] != 'Alias_Native') {
			$input_errors[] = "Action setting must be defined as 'Alias Native' when using 'Invert Source'"
						. " with Advanced Inbound firewall rule settings.";
		}

		if ($_POST['autoaddrnot_out'] == 'on' && $_POST['action'] != 'Alias_Native') {
			$input_errors[] = "Action setting must be defined as 'Alias Native' when using 'Invert Destination'"
						. " with Advanced Outbound firewall rule settings.";
		}
	}

	// Avoid creating a permit rule on WAN with 'any'
	if ($_POST['action'] == 'Permit_Inbound' || $_POST['action'] == 'Permit_Both') {
		$pfb_warning = FALSE;
		if ($_POST['autoproto_in'] == '' || $_POST['autoproto_in'] == 'any') {
			$pfb_warning = TRUE;
			$input_errors[] = "Warning: When using an Action setting of 'Permit Inbound or Permit Both',"
					. " you must configure the 'Advanced Inbound Custom Protocol' setting. The current setting of 'Any' is not allowed.";
		}
		if ($_POST['aliasports_in'] == '' && $_POST['aliasaddr_in'] == '') {
			$pfb_warning = TRUE;
			$input_errors[] = "Warning:  When using an Action setting of 'Permit Inbound or Permit Both',"
					. " you must configure at least one of 'Advanced Inbound Custom Port/Destination' settings.";
		}
		if ($pfb_warning) {
			$input_errors[] = '';
			$input_errors[] = '===> WARNING <===';
			$input_errors[] = "Improper Permit rules on the WAN can catastrophically impact the security of your network!";
		}
	}

	// Validate Custom List
	if (!empty($_POST['custom'])) {
		// issue #1723: the ingestion prologue already normalized CRLF/CR to LF, so
		// per-line validation now splits on "\n" (the pre-#1723 "\r\n" split matched
		// a browser's raw CRLF submission; that separator no longer survives ingestion).
		$customlist = explode("\n", $_POST['custom']);
		if (!empty($customlist)) {
			foreach ($customlist as $line) {

				if (str_starts_with($line, '#') || empty($line)) {
					continue;
				}
				$value = array_map('trim', preg_split('/(?=#)/', $line));

				switch ($gtype) {
					case 'ipv4':
						// Validate Domain/AS
						if ($_POST['whois_convert'] == 'on') {
							if (strpos($value[0], '.') !== FALSE) {

								// Validate IDN
								if (!ctype_print($value[0]) && (is_string($value[0]) && (strlen($value[0]) > 0))) {
									$value[0] = pfb_idn_to_ascii_wildcard($value[0]);
								}

								if (empty(pfb_filter($value[0], PFB_FILTER_DOMAIN, 'Category_edit'))) {
									$input_errors[] = "Customlist: Invalid Domain name entry: [ " . htmlspecialchars($line) . " ]";
								}
							}
							elseif (empty(pfb_filter($value[0], PFB_FILTER_ALNUM, 'Category_edit'))) {
								$input_errors[] = "Customlist: Invalid AS entry: [ " . htmlspecialchars($line) . " ]";
							}
						}
						else {
							if (!validate_ipv4($value[0])) {
								$input_errors[] = "Customlist: Invalid IPv4 entry: [ " . htmlspecialchars($line) . " ]";
							}
						}
						break;
					case 'ipv6':
						// Validate Domain/AS
						if ($_POST['whois_convert'] == 'on') {
							if (strpos($value[0], '.') !== FALSE) {
								if (empty(pfb_filter($value[0], PFB_FILTER_DOMAIN, 'Category_edit whois_convert'))) {
									$input_errors[] = "Customlist: Invalid Domain name entry: [ " . htmlspecialchars($line) . " ]";
								}
							}
							elseif (empty(pfb_filter($value[0], PFB_FILTER_ALNUM, 'Category_edit whois_convert'))) {
								$input_errors[] = "Customlist: Invalid AS entry: [ " . htmlspecialchars($line) . " ]";
							}
						}
						else {
							if (!validate_ipv6($value[0])) {
								$input_errors[] = "Customlist: Invalid IPv6 entry: [ " . htmlspecialchars($line) . " ]";
							}
						}
						break;
					case 'dnsbl':
						// Validate IDN
						if (!ctype_print($value[0]) && (is_string($value[0]) && (strlen($value[0]) > 0))) {
							$value[0] = pfb_idn_to_ascii_wildcard($value[0]);
						}

						if (empty(pfb_filter($value[0], PFB_FILTER_DOMAIN, 'Category_edit'))) {
							$input_errors[] = "Customlist: Invalid Domain name entry: [ " . htmlspecialchars($line) . " ]";
						}
						break;
				}
			}
		}
	}

	if (!$input_errors) {
		// issue #3955: the row at this index must still be the group this form loaded ('' for a new one: a row that is still free).
		// Compared as posted, never sanitized: it names a stored value.
		$pfb_loaded_name = $_POST['aliasname_loaded'] ?? NULL;
		// issue #4111: the names of the other groups as Core reads them. Core takes only one group of a name.
		$pfb_other_names = preg_replace('/\W/', '',
			array_column(array_diff_key(PfbConfig::readSection("installedpackages/{$conf_type}/config"), [$rowid => TRUE]), 'aliasname'));
		if (!is_string($pfb_loaded_name) || $pfb_loaded_name !== config_get_path("installedpackages/{$conf_type}/config/{$rowid}/aliasname", '')) {
			$input_errors[] = 'Groups: this group was changed by another save, so these settings were not saved. Reload the Groups page.';
		} elseif (in_array($_POST['aliasname'], $pfb_other_names, TRUE)) {
			$input_errors[] = "Info: Name field [ {$_POST['aliasname']} ] is already used by another group of this type. Names must be unique.";
		} elseif ($gtype == 'dnsbl' && $_POST['action'] !== 'unbound' && config_get_path("installedpackages/{$conf_type}/config/{$rowid}/action") === 'unbound'
		    && ($pfb_in_policy = pfb_policy_dnsbl_group_refusal($pfb_loaded_name)) !== NULL) {	// issue #1621
			$input_errors[] = 'Groups: ' . htmlspecialchars($pfb_in_policy, ENT_NOQUOTES);
		} elseif ($gtype == 'dnsbl' && $_POST['aliasname'] !== $pfb_loaded_name && strlen($_POST['aliasname']) > 128) {	// a Group Policy holds no longer name
			$input_errors[] = 'Info: Name field cannot exceed 128 characters.';
		} else {	// issue #5237: a feed and a group's Custom List must not get the same name
			$pfb_headers_posted = array_values(array_filter($_POST, static fn($pfb_key): bool => str_starts_with((string) $pfb_key, 'header-'), ARRAY_FILTER_USE_KEY));
			$input_errors = array_merge($input_errors, pfb_custom_list_header_errors(PfbConfig::readSection("installedpackages/{$conf_type}/config"),
				$rowid, $_POST['aliasname'], $_POST['custom'] !== '', $pfb_headers_posted));
		}
	}

	if (!$input_errors) {
		// issue #3288: a VALIDATED per-row Save runs the upgrade facade BEFORE
		// persisting the submitted choice, or an explicit choice on a still-legacy
		// box leaves the marker unset and gets reconverted by a later migration.
		if ($gtype == 'dnsbl') {
			pfb_dnsbl_policy_upgrade();
		}

		$pfb_old_aliasname = config_get_path("installedpackages/{$conf_type}/config/{$rowid}/aliasname", '');
		// issue #4111: of a stored pair of groups with one name, the policies and the open failures are those of the first
		if (in_array($pfb_old_aliasname, array_column(array_slice(PfbConfig::readSection("installedpackages/{$conf_type}/config"), 0, (int) $rowid), 'aliasname'), TRUE)) {
			$pfb_old_aliasname = '';
		}

		// foreign structure: pfblockernglistsv4/v6/dnsbl per-row keys are not in registry
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/aliasname", $_POST['aliasname'] ?: '');

		if (isset($_POST['description']) && !empty($_POST['description'])) {
			// issue #1723: already sanitized by the ingestion prologue above -- pfb_filter()'s
			// own universal control-char gate would otherwise reject the whole (unsanitized)
			// value instead of just the control char, and silently store '' instead.
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/description", pfb_filter($_POST['description'], PFB_FILTER_HTML, 'Category_edit') ?: '');
		} else {
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/description", '');
		}

		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/action", $_POST['action'] ?: 'Disabled');
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/cron", $_POST['cron'] ?: 'Never');
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/schedule_override", $_POST['schedule_override'] ?? '');
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/schedule_weekday", $_POST['schedule_weekday']);
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/schedule_hour", $_POST['schedule_hour']);
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/schedule_minute", $_POST['schedule_minute']);
		config_del_path("installedpackages/{$conf_type}/config/{$rowid}/dow");
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/sort", $_POST['sort'] ?: 'sort');

		// issue #1723: already sanitized by the ingestion prologue above -- plain read.
		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/srcint", $_POST['srcint'] ?: '');
		foreach (PFB_FEED_SCRIPT_CELLS as $pfb_cell) {	// issue #5976: an earlier release stored them here; the form has them on each feed
			config_del_path("installedpackages/{$conf_type}/config/{$rowid}/{$pfb_cell}");
		}

		if ($gtype == 'ipv4' || $gtype == 'ipv6') {
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/aliaslog", $_POST['aliaslog'] ?: 'enabled');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/stateremoval", $_POST['stateremoval'] ?: 'enabled');

			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoaddrnot_in", pfb_filter($_POST['autoaddrnot_in'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoports_in", pfb_filter($_POST['autoports_in'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/aliasports_in", $_POST['aliasports_in'] ?: '');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoaddr_in", pfb_filter($_POST['autoaddr_in'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autonot_in", pfb_filter($_POST['autonot_in'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/aliasaddr_in", $_POST['aliasaddr_in'] ?: '');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoproto_in", $_POST['autoproto_in'] ?: 'any');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/agateway_in", $_POST['agateway_in'] ?: 'default');

			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoaddrnot_out", pfb_filter($_POST['autoaddrnot_out'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoports_out", pfb_filter($_POST['autoports_out'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/aliasports_out", $_POST['aliasports_out'] ?: '');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoaddr_out", pfb_filter($_POST['autoaddr_out'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autonot_out", pfb_filter($_POST['autonot_out'], PFB_FILTER_ON_OFF, 'Category_edit'));
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/aliasaddr_out", $_POST['aliasaddr_out'] ?: '');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/autoproto_out", $_POST['autoproto_out'] ?: 'any');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/agateway_out", $_POST['agateway_out'] ?: 'default');

			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/suppression_cidr", $_POST['suppression_cidr'] ?: 'Disabled');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/whois_convert", pfb_filter($_POST['whois_convert'], PFB_FILTER_ON_OFF, 'Category_edit'));
		}
		else {
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/logging", $_POST['logging'] ?: $pfb_logging_default);
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/order", $_POST['order'] ?: 'default');
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/filter_top1m", pfb_filter($_POST['filter_top1m'], PFB_FILTER_ON_OFF, 'Category_edit'));
		}

		config_set_path("installedpackages/{$conf_type}/config/{$rowid}/custom", base64_encode($_POST['custom'] ?? ''));

		$rowhelper_exist = array();
		foreach ($_POST as $key => $value) {

			// Parse 'rowhelper' tables and save new values
			if (strpos($key, '-') !== FALSE) {
				$k_field = explode('-', $key);

				// Collect all rowhelper keys
				$rowhelper_exist[$k_field[1]] = '';
				if (in_array($k_field[0], array_merge(PFB_FEED_CREDENTIAL_CELLS, PFB_FEED_SCRIPT_CELLS, PFB_FEED_CATALOG_CELLS), TRUE)) {
					continue;	// stored with its row below
				}

				// issue #1737: header/url already sanitized by the ingestion
				// prologue above -- plain read here, same bytes the validation
				// loop evaluated.
				if (!empty($value) && $k_field[0] != 'url') {
					$value = pfb_filter($value, PFB_FILTER_HTML, 'Category_edit save');
				}
				if (($k_field[0] == 'url') && ($_POST["format-{$k_field[1]}"] == 'asn')) {
					$value = htmlentities($value);
				}
				config_set_path("installedpackages/{$conf_type}/config/{$rowid}/row/{$k_field[1]}/{$k_field[0]}", $value);
			}
		}

		// Remove all undefined rowhelpers
		foreach (config_get_path("installedpackages/{$conf_type}/config/{$rowid}/row", []) as $r_key => $row) {
			if (!isset($rowhelper_exist[$r_key])) {
				config_del_path("installedpackages/{$conf_type}/config/{$rowid}/row/{$r_key}");
			}
		}

		// A row's index names another feed once the page sorted the rows: each row's scripts, catalog feed and use of a credential set are the posted ones, or none
		$pfb_rows_now = config_get_path("installedpackages/{$conf_type}/config/{$rowid}/row", []);
		foreach ($pfb_rows_now as $r_key => $row) {
			$row = array_diff_key($row, array_flip(array_merge(PFB_FEED_CREDENTIAL_CELLS, PFB_FEED_SCRIPT_CELLS, PFB_FEED_CATALOG_CELLS)));
			foreach (array_merge(PFB_FEED_SCRIPT_CELLS, PFB_FEED_CATALOG_CELLS) as $pfb_cell) {
				if (($_POST["{$pfb_cell}-{$r_key}"] ?? '') !== '') {
					$row[$pfb_cell] = $_POST["{$pfb_cell}-{$r_key}"];
				}
			}
			config_set_path("installedpackages/{$conf_type}/config/{$rowid}/row/{$r_key}", $row + pfb_feed_credential_cells(pfb_feed_posted_row($_POST, (string) $r_key)));
		}
		$pfb_http_feeds = pfb_feed_credentials_over_http(config_get_path("installedpackages/{$conf_type}/config/{$rowid}/row", []));

		// Remove unused xml tag
		config_del_path("installedpackages/{$conf_type}/config/{$rowid}/infolists");

		if ($gtype == 'dnsbl' && $pfb_old_aliasname !== '' && $pfb_old_aliasname !== $_POST['aliasname']) {
			pfb_policy_dnsbl_group_renamed($pfb_old_aliasname, $_POST['aliasname']);	// issue #1621: in the write that renames the group
		}
		$name = config_get_path("installedpackages/{$conf_type}/config/{$rowid}/aliasname") ?: 'Unknown';
		$savemsg = "Saved [ Type:{$type}, Name:{$name} ] configuration";
		$pfb_written = write_config("pfBlockerNG: {$savemsg}");
		$pfb_write_failed = pfb_dns_config_write_failed($pfb_written);
		if ($pfb_write_failed) {
			$input_errors[] = 'Groups: the configuration could not be written, so these settings were not saved. Save again in a moment.';
		} else {
			pfb_core_settings_changed(NULL, TRUE);
			pfb_mark_pending_changes();	// applies on the next Update, not on save
			// issue #1014/#1019/#2060: a rename closes the OLD alias's alias-pass-managed ledger entries (download, script)
			// so it does not orphan them; issue #3945: only once the write is made, never for a save that was refused.
			if ($pfb_old_aliasname !== '' && $pfb_old_aliasname !== ($_POST['aliasname'] ?: '')) {
				pfb_sync_status_close_removed_alias($gtype, $pfb_old_aliasname, $pfb['outpostdir']);
			}
			if ($pfb_http_feeds) {
				$savemsg .= '. Warning: these feeds send their credentials unencrypted, over http://: ' . implode(', ', $pfb_http_feeds);
			}
			header("Location: /pfblockerng/pfblockerng_category_edit.php?type={$gtype}&rowid={$rowid}&savemsg=" . urlencode($savemsg));
			exit;
		}
	}
	if ($input_errors) {
		// Restore $_POST data on input errors
		foreach ($_POST as $key => $value) {
			if (strpos($key, '-') !== FALSE) {
				$k_field = explode('-', $key);
				$rowdata[$rowid]['row'][$k_field[1]][$k_field[0]] = $value;
			}
			else {
				$pconfig[$key] = $value;
			}
		}
	}
}
else {

	if ($action == 'addgroup' || $action == 'add' || $action == 'link') {
		;
	} else {
		$rowdata = PfbConfig::readSection("installedpackages/{$conf_type}/config");
	}

	$pconfig				= array();

	// issue #1211: a fresh add/addgroup row only populates a handful of
	// $rowdata[$rowid] keys -- every other read needs its save-path default (:743-790).
	$pconfig['aliasname']			= $rowdata[$rowid]['aliasname'] ?? '';
	$pconfig['description']			= $rowdata[$rowid]['description'] ?? '';
	$pconfig['action']			= is_string($rowdata[$rowid]['action'] ?? NULL)
				? $rowdata[$rowid]['action'] : 'Disabled';
	$pfb_schedule_cron = $rowdata[$rowid]['cron'] ?? NULL;
	$pconfig['cron']			= is_string($pfb_schedule_cron)
				&& in_array($pfb_schedule_cron, ['Never', '01hour', '02hours', '03hours', '04hours', '06hours', '08hours', '12hours', 'EveryDay', 'Weekly'], TRUE)
				? $pfb_schedule_cron : 'Never';
	$pconfig['sort']			= $rowdata[$rowid]['sort'] ?? 'sort';
	$pfb_schedule_row = is_array($rowdata[$rowid] ?? NULL) ? $rowdata[$rowid] : [];
	$pfb_schedule_seed = pfb_category_schedule_validate(
		['schedule_override' => ''],
		$pfb_schedule_row,
		$pfb_schedule_general,
		$pconfig['cron'],
		$pconfig['action'],
		!empty($pfb_schedule_row['row'])
	);
	$pconfig['schedule_override'] = in_array($pfb_schedule_row['schedule_override'] ?? '', ['', 'on'], TRUE)
		? ($pfb_schedule_row['schedule_override'] ?? '') : '';
	$pconfig['schedule_weekday'] = $pfb_schedule_seed['values']['schedule_weekday'] ?? $pfb_schedule_general['pfb_schedule_weekday'];
	$pconfig['schedule_hour'] = $pfb_schedule_seed['values']['schedule_hour'] ?? $pfb_schedule_general['pfb_schedule_hour'];
	$pconfig['schedule_minute'] = $pfb_schedule_seed['values']['schedule_minute'] ?? $pfb_schedule_general['pfb_schedule_minute'];

	$pconfig['srcint']			= $rowdata[$rowid]['srcint'] ?? '';

	if ($gtype == 'ipv4' || $gtype == 'ipv6') {
		$pconfig['aliaslog']		= $rowdata[$rowid]['aliaslog'] ?? 'enabled';
		$pconfig['stateremoval']	= $rowdata[$rowid]['stateremoval'] ?? 'enabled';

		$pconfig['autoaddrnot_in']	= $rowdata[$rowid]['autoaddrnot_in'] ?? '';
		$pconfig['autoports_in']	= $rowdata[$rowid]['autoports_in'] ?? '';
		$pconfig['aliasports_in']	= $rowdata[$rowid]['aliasports_in'] ?? '';
		$pconfig['autoaddr_in']		= $rowdata[$rowid]['autoaddr_in'] ?? '';
		$pconfig['autonot_in']		= $rowdata[$rowid]['autonot_in'] ?? '';
		$pconfig['aliasaddr_in']	= $rowdata[$rowid]['aliasaddr_in'] ?? '';
		$pconfig['autoproto_in']	= $rowdata[$rowid]['autoproto_in'] ?? 'any';
		$pconfig['agateway_in']		= $rowdata[$rowid]['agateway_in'] ?? 'default';

		$pconfig['autoaddrnot_out']	= $rowdata[$rowid]['autoaddrnot_out'] ?? '';
		$pconfig['autoports_out']	= $rowdata[$rowid]['autoports_out'] ?? '';
		$pconfig['aliasports_out']	= $rowdata[$rowid]['aliasports_out'] ?? '';
		$pconfig['autoaddr_out']	= $rowdata[$rowid]['autoaddr_out'] ?? '';
		$pconfig['autonot_out']		= $rowdata[$rowid]['autonot_out'] ?? '';
		$pconfig['aliasaddr_out']	= $rowdata[$rowid]['aliasaddr_out'] ?? '';
		$pconfig['autoproto_out']	= $rowdata[$rowid]['autoproto_out'] ?? 'any';
		$pconfig['agateway_out']	= $rowdata[$rowid]['agateway_out'] ?? 'default';

		$pconfig['suppression_cidr']	= $rowdata[$rowid]['suppression_cidr'] ?? 'Disabled';
		$pconfig['whois_convert']	= $rowdata[$rowid]['whois_convert'] ?? '';
	}
	else {
		// issue #3288: a fresh row gets the live-inheritance token; an EXISTING
		// row's stored choice -- however spelled, including historical
		// absent/''/'Enabled' -- is resolved via the shared, legacy-aware normalizer.
		$pconfig['logging']		= $pfb_row_is_fresh
			? 'default'
			: pfb_dnsbl_group_logging($rowdata[$rowid]['logging'] ?? NULL, $pfb['dnsbl_policy_legacy']);
		$pconfig['order']		= $rowdata[$rowid]['order'] ?? 'default';
		$pconfig['filter_top1m']	= $rowdata[$rowid]['filter_top1m'] ?? '';
	}

	$pconfig['custom']			= base64_decode($rowdata[$rowid]['custom'] ?? '');
}

// issue #3955: the group as this form loads it ('' for a new one). Set here for a GET only: a POST re-render holds the posted name (or '') already.
if (!isset($pconfig['aliasname_loaded'])) {
	$pconfig['aliasname_loaded'] = config_get_path("installedpackages/{$conf_type}/config/{$rowid}/aliasname", '');
}

if (!pfb_group_action_valid($pconfig['action'] ?? NULL, $gtype)) {
	$pconfig['action'] = 'Disabled';
}

if ($input_errors) {
	print_input_errors($input_errors);
}

// Define default Alerts Tab href link (Top row)
$get_req = pfb_alerts_default_page();

$tab_array	= array();
$tab_array[]	= array(gettext('General'),	FALSE,			'/pfblockerng/pfblockerng_general.php');
$tab_array[]	= array(gettext('IP'),		$active['ip'],		'/pfblockerng/pfblockerng_ip.php');
$tab_array[]	= array(gettext('DNS'),	$active['dnsbl'],	'/pfblockerng/pfblockerng_dns_general.php');
$tab_array[]	= array(gettext('Update'),	FALSE,			'/pfblockerng/pfblockerng_update.php');
$tab_array[]	= array(gettext('Reports'),	FALSE,			"/pfblockerng/pfblockerng_alerts.php{$get_req}");
$tab_array[]	= array(gettext('Feeds'),	FALSE,			'/pfblockerng/pfblockerng_feeds.php');
$tab_array[]	= array(gettext('Logs'),	FALSE,			'/pfblockerng/pfblockerng_log.php');
$tab_array[]	= array(gettext('Diagnostics'),	FALSE,			'/pfblockerng/pfblockerng_diagnostics.php');
$tab_array[]	= array(gettext('Sync'),	FALSE,			'/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);

$tab_array 	= array();
if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$tab_array[]	= array(gettext('General'),	FALSE,			'/pfblockerng/pfblockerng_ip.php');
	$tab_array[]	= array(gettext('IPv4'),	$active['ipv4'],	'/pfblockerng/pfblockerng_category.php?type=ipv4');
	$tab_array[]	= array(gettext('IPv6'),	$active['ipv6'],	'/pfblockerng/pfblockerng_category.php?type=ipv6');
	$tab_array[]	= array(gettext('GeoIP'),	FALSE,			'/pfblockerng/pfblockerng_category.php?type=geoip');
	$tab_array[]	= array(gettext('Reputation'),	FALSE,			'/pfblockerng/pfblockerng_reputation.php');
	$tab_array[]	= array(gettext('CrowdSec'),	FALSE,			'/pfblockerng/pfblockerng_crowdsec.php');
}
else {
	$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
	$tab_array[]	= array(gettext('Status'),	FALSE,	'/pfblockerng/pfblockerng_dns_status.php');
	$tab_array[]	= array(gettext('DNSBL'),	FALSE,	'/pfblockerng/pfblockerng_dnsbl.php');
	$tab_array[]	= array(gettext('DNSBL Groups'),	$active['dnsbl'],	'/pfblockerng/pfblockerng_category.php?type=dnsbl');
	$tab_array[]	= array(gettext('DNSBL Category'),	FALSE,			'/pfblockerng/pfblockerng_blacklist.php');
	$tab_array[]	= array(gettext('DNSBL SafeSearch'),	FALSE,			'/pfblockerng/pfblockerng_safesearch.php');
	$tab_array[]	= array(gettext('User Groups'),	FALSE,	'/pfblockerng/pfblockerng_user_groups.php');
	$tab_array[]	= array(gettext('Group Policies'),	FALSE,	'/pfblockerng/pfblockerng_group_policies.php');
}
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

if (empty($gtype)) {
	print ('No Category type selected.');
	exit;
}

if (isset($savemsg)) {
	print_info_box($savemsg);
}

if (isset($_REQUEST['savemsg']) && is_string($_REQUEST['savemsg'])) {
	$savemsg = htmlspecialchars($_REQUEST['savemsg']);
	print_info_box($savemsg);
}

$form = new Form("Save {$type} Settings");
$form->addGlobal(new Form_Input('atype', 'atype', 'hidden', "{$atype}"));
$form->addGlobal(new Form_Input('type', 'type', 'hidden', "{$gtype}"));
$form->addGlobal(new Form_Input('rowid', 'rowid', 'hidden', "{$rowid}"));
$form->addGlobal(new Form_Input('act', 'act', 'hidden', "{$action}"));
$form->addGlobal(new Form_Input('id', 'id', 'hidden', "{$id}"));
$form->addGlobal(new Form_Input('aliasname_loaded', 'aliasname_loaded', 'hidden', $pconfig['aliasname_loaded']));

// Build 'Shortcut Links' section
$section = new Form_Section('Info');
$section->addInput(new Form_StaticText(
	'Links',
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">Firewall Aliases</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">Firewall Rules</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">Firewall Logs</a></small>'
));

$group = new Form_Group('Name / Description');
$group->add(new Form_Input(
	'aliasname',
	'Name (No spaces or special/Int. chars)',
	'text',
	$pconfig['aliasname']
))->setWidth(3);

$group->add(new Form_Input(
	'description',
	'Description',
	'text',
	$pconfig['description']
))->setWidth(6);
$section->add($group);

$length_txt = '';
if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$length_txt = "&nbsp;( Max 24 characters )";
}

$section->addInput(new Form_StaticText(
	NULL,
	"Enter Name{$length_txt} and Description."
	. '<div class="infoblock alert-info clearfix">'
	. 'Do not prefix the Alias Name with <strong>pfB_</strong> or <strong>pfb_</strong><br />'
	. 'Do not add a <strong>_v4</strong> or <strong>_v6</strong> suffix to the Alias Name.<br />'
	. '<strong>Names must be unique.</strong><br />'
	. '<strong>International, special or space characters are not allowed.</strong>'
	. '</div>'));

$form->add($section);

// Build 'Source Definitions' section
$section = new Form_Section("{$type} Source Definitions", 'sourcedefinitions');

// Add empty row placeholder if no rows defined
if (empty($rowdata[$rowid]['row'])) {
	$rowdata = array();
	$rowdata[$rowid]['row'] = array (	array(	'format'	=> 'Auto',
							'state' 	=> 'Disabled',
							'url'		=> '',
							'header'	=> '' ) );
}

$rowdata[$rowid] = pfb_feed_group_scripts($rowdata[$rowid]);	// issue #5976

// issue #5692: a feed that takes its source or script from the catalog shows what it is now
$rowdata[$rowid]['row'] = array_map(static fn(mixed $row): mixed => is_array($row) ? pfb_catalog_row_now($row, $pfb_catalog_feeds) : $row, $rowdata[$rowid]['row']);

// issue #1496: $input_errors is now unconditionally an array -- isset() would
// always be TRUE and permanently disable the sort/rebuild below; empty()
// preserves the original "no errors were recorded" semantics.
// issue #5823: keep every row, also those that share a header -- the save deletes a stored row that is not posted
if (empty($input_errors) && (empty($rowdata[$rowid]['sort']) || $rowdata[$rowid]['sort'] == 'sort')) {
	$final = $rowdata[$rowid]['row'];
	usort($final, static fn(array $a, array $b): int =>
		(($a['state'] == 'Disabled') <=> ($b['state'] == 'Disabled')) ?: strnatcasecmp($a['header'] ?? '', $b['header'] ?? ''));
	$rowdata[$rowid]['row'] = $final;
}

$numrows	= (count($rowdata[$rowid]['row']) -1) ?: 0;

// Issue #4983: the columns of a feed's credential set, shown once this firewall has a set or a feed names one
$pfb_credential_options = array('' => gettext('No credentials'));
foreach (array_keys(pfb_credential_sets()) as $pfb_credential_id) {
	$pfb_credential_options[$pfb_credential_id] = $pfb_credential_id;
}
// A link to each set that this group's feeds name and this firewall does not have, such as that of a feed just added from the catalog
$pfb_credential_links = array();
foreach ($rowdata[$rowid]['row'] as $row) {
	$pfb_credential_id = is_array($row) && is_string($row['credential'] ?? NULL) ? $row['credential'] : '';
	if (!isset($pfb_credential_options[$pfb_credential_id])) {
		$pfb_credential_options[$pfb_credential_id] = sprintf(gettext('%s (not on this firewall)'), $pfb_credential_id);
		$pfb_credential_links[] = '<a href="' . htmlspecialchars(pfb_credential_set_url($pfb_credential_id)) . '">'
			. htmlspecialchars(pfb_catalog_credentials()[$pfb_credential_id]['label'] ?? $pfb_credential_id) . '</a>';
	}
}
$pfb_show_credentials = count($pfb_credential_options) > 1;
if ($pfb_credential_links) {
	print_info_box(sprintf(gettext('This group has a feed whose credentials are not on this firewall: %s. Save the group, enter them, then enable the feed.'),
		implode(', ', $pfb_credential_links)), 'warning', FALSE);
}

// issue #6124: the countries of the Source field lookup, and those of the group that the data no longer has
if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$geoip_isos = pfb_geoip_isos();
	$pfb_countries_gone = array();
	foreach ($geoip_isos === '' ? array() : $rowdata[$rowid]['row'] as $row) {
		if (is_array($row) && ($row['format'] ?? '') === 'geoip' && ($row['state'] ?? '') !== 'Disabled' && is_string($row['url'] ?? NULL) && $row['url'] !== ''
		    && !isset(pfb_geoip_sources($geoip_isos)[pfb_geoip_code($row['url'])])) {
			$pfb_countries_gone[] = htmlspecialchars($row['url']);
		}
	}
	if ($pfb_countries_gone) {
		print_info_box(sprintf(gettext('The GeoIP data no longer has these countries of the group: %s. Their last lists stay in use until you remove them.'),
			implode(', ', $pfb_countries_gone)), 'warning', FALSE);
	}
}

$pfb_show_catalog = array_filter(array_column($rowdata[$rowid]['row'], 'catalog_feed')) !== [];
$pfb_show_scripts = $pfb_script_options !== ['pre' => [], 'post' => []] || $pfb_show_catalog;

$rowcounter	= 0;
$failed		= '';	// Failed download help text

foreach ($rowdata[$rowid] as $tags) {

	if (!isset($tags[$rowcounter]['state'])) {
		continue;
	}

	foreach ($tags as $r_id => $row) {

		$line_label = 'XXXX';	// Used to signal JQuery removal of html label column (To allow utilizing of full page width)

		$group = new Form_Group($line_label);
		$group->addClass('repeatable');

		if (($rowdata[$rowid]['sort'] ?? '') == 'no-sort') {

			// ADR-63: the gutter number is refreshed client-side after every staged
			// drag/anchor-click move (pfb_reorder_init's onAfterMove); '.pfb-gutter' is
			// its refresh target.
			$group->add(new Form_StaticText(
					'',
					"&nbsp;<sub class=\"pfb-gutter\">" . str_replace('X', '&nbsp; ', str_pad($r_id +1, 2, 'X', STR_PAD_LEFT)) . "</sub>&nbsp;"
			))->setWidth(1);
		}

		if (!empty($options_format)) {
			$group->add(new Form_Select(
					'format-' . $r_id,
					'',
					$row['format'],
					$options_format
			))->setHelp(($numrows == $rowcounter) ? 'Format' : NULL)
			  ->setAttribute('size', 1)
			  ->setAttribute('style', 'width: auto')
			  ->setAttribute('onclick', '')
			  ->setWidth(1);
		}

		// Enable state field (via POST)
		if ($chg_state) {
			$row['state'] = 'Enabled';
		}
		// issue #6124: a country stored on Hold or Flex runs as ON; pfb_entry_choices() offers it ON and OFF
		if ($gtype != 'dnsbl' && in_array($row['state'], ['Hold', 'Flex'], TRUE) && strtolower((string) ($row['format'] ?? '')) === 'geoip') {
			$row['state'] = 'Enabled';
		}

		$group->add(new Form_Select(
			'state-' . $r_id,
			'',
			$row['state'],
			$options_state
		))->setHelp(($numrows == $rowcounter) ? 'State' : NULL)
		  ->setAttribute('style', 'width: auto')
		  ->setAttribute('size', 1)
		  ->setWidth(1);

		$group->add(new Form_Input(
				'url-' . $r_id,
				'',
				'text',
				// issue #4472: a non-ASN source shows (and a Save posts back) its &amp; layers decoded
				(($row['format'] == 'asn') ? html_entity_decode($row['url'])
					: (is_string($row['url']) ? pfb_feed_url_unescape($row['url'], (string) $row['format']) : $row['url']))
		))->setHelp(($numrows == $rowcounter) ? 'Source' : NULL)
		  ->setWidth(5);

		if (strpos($pconfig['action'], 'Deny_') !== FALSE) {
			$folder = "{$pfb['denydir']}";
		} elseif (strpos($pconfig['action'], 'Permit_') !== FALSE) {
			$folder = "{$pfb['permitdir']}";
		} elseif (strpos($pconfig['action'], 'Match_') !== FALSE) {
			$folder = "{$pfb['matchdir']}";
		} elseif (strpos($pconfig['action'], 'unbound') !== FALSE) {
			$folder = "{$pfb['dnsdir']}";
		} else {
			$folder = FALSE;
		}

		// Indicate any failed downloads with yellow select field background
		$failed_bg = '';
		if ($folder && file_exists("{$folder}/{$row['header']}{$suffix}.fail")) {
			$failed_bg = 'background-color: #FFFF00; color: black;';
			$failed = "<span style=\"color: black; background-color: #FFFF00; border-style: groove;\">&emsp;Failed download(s) highlighted in yellow.&emsp;</span>";
		}

		$group->add(new Form_Input(
				'header-' . $r_id,
				'',
				'text',
				$row['header']
		))->setHelp(($numrows == $rowcounter) ? 'Header/Label' : NULL)
		  ->setAttribute('style', $failed_bg)
		  ->setWidth(3);

		// ADR-31: per-row Deny/Permit action for DNSBL feeds.
		// Absent or unrecognised value defaults to 'Deny' (block) — matches the engine default.
		// Dynamic per-row key (like 'logging') — saved by the rowhelper loop below; not via PfbConfig.
		if ($gtype == 'dnsbl') {
			$row_action_val = (isset($row['action']) && $row['action'] === 'Permit') ? 'Permit' : 'Deny';
			$group->add(new Form_Select(
				'action-' . $r_id,
				'',
				$row_action_val,
				$options_row_action
			))->setHelp(($numrows == $rowcounter) ? 'Action' : NULL)
			  ->setAttribute('style', 'width: auto')
			  ->setAttribute('size', 1)
			  ->setWidth(1);
		}

		// Delete row button
		$group->add(new Form_Button(
			'deleterow' . $rowcounter,
			'Delete',
			NULL,
			'fa-solid fa-trash-can'
		))->removeClass('btn-primary')
		  ->addClass('btn-warning btn-xs')->setWidth(1);

		// issue #5692: a feed of the catalog has the catalog's source, or its own, and keeps its place in the catalog either way
		$pfb_catalog_id = is_string($row['catalog_feed'] ?? NULL) ? $row['catalog_feed'] : '';
		if ($pfb_catalog_id !== '') {
			$pfb_catalog_feed = $pfb_catalog_feeds[$pfb_catalog_id] ?? NULL;
			$pfb_catalog_usable = $pfb_catalog_feed === NULL || pfb_catalog_source_usable(array(), $pfb_catalog_feed);	// else the user fills in the address
			$pfb_catalog_select = new Form_Select(
				'catalog_source-' . $r_id,
				'',
				($pfb_catalog_usable && ($row['catalog_source'] ?? '') === 'on' ? '' : 'own:') . $pfb_catalog_id,
				($pfb_catalog_usable ? array($pfb_catalog_id => gettext('Use the catalog\'s source')) : array()) + array("own:{$pfb_catalog_id}" => gettext('Use my own source'))
			);
			if ($pfb_catalog_feed !== NULL && $pfb_catalog_usable) {
				$pfb_catalog_select->setAttribute('data-source', json_encode(pfb_feed_source_columns(pfb_catalog_feed_row($pfb_catalog_feed))));
			}
			$group->add($pfb_catalog_select)->setHelp(($numrows == $r_id) ? 'Feeds catalog' : NULL)
			  ->setAttribute('aria-label', gettext('Source of the feed'))
			  ->setWidth(3);
		}

		if ($pfb_show_credentials) {
			[$pfb_auth, $pfb_bearer, $pfb_headers] = pfb_feed_authentication($row);
			$group->add(pfb_name_select(
				'credential-' . $r_id,
				NULL,
				is_string($row['credential'] ?? NULL) ? $row['credential'] : '',
				$pfb_credential_options
			))->setHelp(($numrows == $r_id) ? 'Credentials' : NULL)
			  ->setAttribute('aria-label', gettext('Credential set'))
			  ->setWidth(3);
			$group->add(new Form_Select(
				'auth-' . $r_id,
				'',
				$pfb_auth,
				array('none' => gettext('None'), 'basic' => gettext('Basic auth'), 'bearer' => gettext('Bearer token'))
			))->setHelp(($numrows == $r_id) ? 'Authentication' : NULL)
			  ->setAttribute('aria-label', gettext('Authentication'))
			  ->setWidth(2);
			foreach (array(
			    array('basic_user', gettext('Basic user field'), $row['basic_user'] ?? '', 2),
			    array('basic_password', gettext('Basic password field'), $row['basic_password'] ?? '', 2),
			    array('bearer', gettext('Token field'), $pfb_bearer, 2),
			    array('headers', gettext('Headers'), $pfb_headers, 3)) as [$pfb_cell, $pfb_label, $pfb_value, $pfb_width]) {
				$group->add(new Form_Input("{$pfb_cell}-{$r_id}", '', 'text', $pfb_value, array('placeholder' => $pfb_label, 'aria-label' => $pfb_label, 'autocomplete' => 'off')))
				  ->setWidth($pfb_width);
			}
		}

		if ($pfb_show_scripts) {
			foreach (array('pre' => gettext('Pre-process Script'), 'post' => gettext('Post-process Script')) as $pfb_when => $pfb_label) {
				$pfb_script = is_string($row["script_{$pfb_when}"] ?? NULL) ? $row["script_{$pfb_when}"] : '';
				$pfb_script_choices = array('' => $pfb_when === 'pre' ? gettext('No pre-process script') : gettext('No post-process script'));
				if ($pfb_when === 'pre' && $pfb_catalog_id !== '') {
					$pfb_catalog_script = $pfb_catalog_feed === NULL ? $pfb_script : $pfb_catalog_feed['script'] ?? '';
					$pfb_script_choices = array("catalog:{$pfb_catalog_script}" => sprintf(gettext('Catalog default (%s)'), $pfb_catalog_script === '' ? gettext('none') : $pfb_catalog_script))
						+ $pfb_script_choices;
					$pfb_script = ($row['catalog_script'] ?? '') === 'on' ? "catalog:{$pfb_catalog_script}" : $pfb_script;
				}
				$group->add(new Form_Select(
					"script_{$pfb_when}-{$r_id}",
					'',
					$pfb_script,
					$pfb_script_choices + $pfb_script_options[$pfb_when]
				))->setHelp(($numrows == $r_id) ? $pfb_label : NULL)
				  ->setAttribute('aria-label', $pfb_label)
				  ->setWidth(3);
			}
		}

		$rowcounter++;
		$section->add($group);
	}
}

// Build Guideline text
// How automatic rules use an IP alias (issue #354): shared by the Source Definitions guide and the Custom List help.
$alias_roles = '<p>Feed entries and <strong>Custom List</strong> entries are combined into this IP alias.</p>'
	. '<ul>'
	. '<li>Inbound automatic rules match the alias as the source address.</li>'
	. '<li>Outbound automatic rules match the alias as the destination address.</li>'
	. '<li>Both-direction actions create both rules. Alias-only actions create no automatic rule; you choose its role in your own rules.</li>'
	. '</ul>';

$infotxt = '<dl class="dl-horizontal">';

if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$infotxt .= '<dt>Format:</dt>
			<dd>Select the Format type:
			<dl class="dl-horizontal">
				<dt><strong>Auto</strong></dt><dd>Default parser</dd>
				<dt><strong>Country</strong></dt><dd>A country of the GeoIP data. Use <strong>Add country</strong>. It is built again whenever new GeoIP data arrives.</dd>
				<dt><strong>Regex</strong></dt><dd>\'Regex\' style parsing (for example HTML lists)</dd>
				<dt><strong>Whois</strong></dt><dd>Convert a domain name into its IP addresses.</dd>
				<dt><strong>ASN</strong></dt><dd>Converts an AS number to its IP ranges using the IPinfo ASN database (needs <strong>ASN IPinfo Token</strong> on <strong>IP</strong>). Autocomplete list from cidr-report.org (type 3+ characters).</dd>
				<dt><strong>RSync</strong></dt><dd>RSync Lists. For a list that needs a login, enter the Source as <code>rsync://user:password@host/module/path</code>.</dd>
			</dl>
			</dd>';
}

$infotxt .= '	<dt>State:</dt>
		<dd>Select the run State:
			<dl class="dl-horizontal">
				<dt><strong>ON</strong></dt><dd>Enable List</dd>
				<dt><strong>OFF</strong></dt><dd>Disable List</dd>
				<dt><strong>HOLD</strong></dt><dd>Download List only once. It is downloaded again if its saved download is lost, or if you set <strong>Force download</strong> to <strong>All feeds</strong> or <strong>All downloadable data</strong> on <strong>Update</strong>.</dd>'
				. ($gtype == 'dnsbl' ? '' : '<dd>A country has only <strong>ON</strong> and <strong>OFF</strong>.</dd>') . '
				<dt><strong>FLEX</strong></dt><dd>After a TLS failure, retry this feed with certificate verification disabled and a widened cipher list (Not Recommended). Only for feeds whose server has a broken certificate chain — the feed\'s contents are then unauthenticated.</dd>
			</dl>
		</dd>
	<dt>Source:</dt>
		<dd>Select Source type:
			<dl class="dl-horizontal">
				<dt>URL:</dt>
		';

if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$infotxt .= '			<dd>External link to source (for example
						<a target="_blank" rel="noopener noreferrer" href="https://rules.emergingthreats.net/blockrules/compromised-ips.txt">ET Compromised</a>,
						<a target="_blank" rel="noopener noreferrer" href="https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt">ET Blocked</a>,
						<a target="_blank" rel="noopener noreferrer" href="https://www.spamhaus.org/drop/drop.txt">Spamhaus Drop</a>)
					</dd>
				<dt>Local file:</dt>
					<dd><code>http(s)://127.0.0.1/filename</code> or <code>/var/db/pfblockerng/filename</code></dd>
				<dt>Country:</dt>
					<dd>Select <strong>Add country</strong> and choose a country from autocomplete. For a local file, set <strong>Format</strong> to <strong>Auto</strong> and enter its path, such as <code>/usr/local/share/pfb_core/geoip/cc/US_v4.txt</code>.</dd>
				<dt>Whois:</dt><dd>Domain name to IP address (for example <code>facebook.com</code>)<br />
					Note: This will only return a partial list of resolved IPs for each Domain!</dd>
				<dt>ASN:</dt><dd>ASN to IP address (for example <code>AS32934</code>)
						(<a target="_blank" rel="noopener noreferrer" href="https://asn.cymru.com/">Click for IP<->ASN Lookup via Team Cymru.com</a>)</dd>
			</dl>
		</dd>';
}
else {
	$infotxt .= '			<dd>External link to source (for example
						<a target="_blank" rel="noopener noreferrer" href="https://pgl.yoyo.org/adservers/serverlist.php?hostformat=;showintro=0">yoyo</a>,
						<a target="_blank" rel="noopener noreferrer" href="https://someonewhocares.org/hosts/hosts">SomeoneWhoCares</a>,
						<a target="_blank" rel="noopener noreferrer" href="https://adaway.org/hosts.txt">Adaway</a>)
					</dd>
				<dt>Local file:</dt>
					<dd><code>http(s)://127.0.0.1/filename</code> or <code>/var/db/pfblockerng/filename</code></dd>
			</dl>
		</dd>';
}

$infotxt .= '<dt>Feeds catalog:</dt>
		<dd>Shown for a feed of the feeds catalog, such as one added from <a href="/pfblockerng/pfblockerng_feeds.php"><strong>Feeds</strong></a>.
			<dl class="dl-horizontal">
				<dt>Use the catalog\'s source:</dt><dd>The address and the way the credentials are sent come from the catalog. If the feed moves, the next download uses the new address. The address you see is the one it has now. The state <strong>FLEX</strong> applies to a new address too.</dd>
				<dt>Use my own source:</dt><dd>Enter them yourself, for example for a mirror. You can go back to the catalog\'s source at any time. A feed whose format is not Auto or Regex always has its own.</dd>
				<dt>Catalog default:</dt><dd>As the Pre-process Script, runs the script that the catalog names for the feed, now and after a change.</dd>
			</dl>
			Everything else about the feed is always yours.
		</dd>
	<dt>Credentials:</dt>
		<dd>The login, key or token a feed sends, kept in a set under <a href="' . PFB_CREDENTIALS_PAGE . '"><strong>Feeds &gt; Credentials</strong></a>. These columns show once a set exists.
			<dl class="dl-horizontal">
				<dt>Source:</dt><dd>Write <code>{field}</code> after the host where the value of that field goes, for example <code>https://example.com/list?key={token}</code>.
					The logs name a source as it is written, with <code>{field}</code>, so the values of a set stay out of the lines pfBlockerNG writes: a key typed into the source itself shows there.</dd>
				<dt>Authentication:</dt><dd>How the feed logs in. Enter the names of the fields that hold the login or the token, not the values themselves.
					<ul>
						<li><strong>None</strong>: the key goes in <strong>Source</strong> or <strong>Headers</strong>.</li>
						<li><strong>Basic auth</strong>: a user and a password.</li>
						<li><strong>Bearer token</strong>: sent as <code>Authorization: Bearer</code>.</li>
					</ul></dd>
				<dt>Headers:</dt><dd>Any other request headers, separated by a bar with a space on each side, for example <code>X-Api-Key: {token} | X-List: full</code></dd>
			</dl>
			Use an <code>https://</code> source: <code>http://</code> sends the values unencrypted.
		</dd>
	<dt>Header/Label:</dt>
		<dd>This field must be <u>unique.</u> This names the file and is referenced in the widget
			(for example <code>Spamhaus_drop</code>, <code>Spamhaus_edrop</code>).
		</dd>';

if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$infotxt .= '<dt>Note:</dt>
			<dd>Source lists must follow the syntax below:<br />
				<strong>Network ranges:</strong> <code>172.16.1.0-172.16.1.255</code>&emsp;
				<strong>IP Address:</strong> <code>172.16.1.10</code>&emsp;
				<strong>CIDR:</strong> <code>172.16.1.0/24</code>
			</dd>
		<dt>IP alias:</dt>
			<dd>' . $alias_roles . '</dd>';
}

if ($gtype == 'dnsbl') {
	$infotxt .= '<dt>Action:</dt>
			<dd>Default: <strong>Deny</strong> — blocks matched domains (standard block feed).<br />
				<strong>Permit</strong> allows matching domains over ordinary feed blocks. <strong>Custom List</strong> entries, <strong>DNSBL Whitelist</strong>, <strong>Regex List</strong>, blocks from your settings and rules marked <code>$important</code> still take precedence.
			</dd>';
}

$pfb_script_help = pfb_category_script_help($list_prefix);
$infotxt .= $pfb_script_help['guide'] . '	</dl>';

// Guideline infoblock
$section->addInput(new Form_StaticText(
		'',
		"{$failed}"
		. ($pfb_show_scripts ? $pfb_script_help['warning'] : '')
		. 'Guidelines:<div class="infoblock alert-info clearfix">'
		. $infotxt . '</div>'
));

// Add 'Change state' and 'Add Row' buttons
$btnadd = new Form_Button(
	'addrow',
	$gtype == 'dnsbl' ? 'Add' : 'Add feed',
	null,
	'fa-solid fa-plus'
);
$btnadd->removeClass('btn-primary')
	->addClass('btn-xs btn-success')
	->setAttribute('title', "Add new entry to {$type} Source Definition table");

$btncountry = '';
if ($gtype != 'dnsbl') {	// issue #6124
	$btncountry = new Form_Button(
		'pfb_addcountry',
		'Add country',
		NULL,
		'fa-solid fa-plus'
	);
	$btncountry->removeClass('btn-primary')
		->addClass('btn-xs btn-success')
		->setAttribute('type', 'button')
		->setAttribute('title', "Add a country to {$type} Source Definition table");
	$btncountry = "{$btncountry}&emsp;";
}

$btnstate = new Form_Button(
	'chgstate',
	'Enable All',
	NULL,
	'fa-solid fa-toggle-on'
);
$btnstate->removeClass('btn-primary')
	 ->addClass('btn-primary btn-xs')
	 ->setAttribute('title', 'Click to Enable all State fields');

$group = new Form_Group(NULL);
$group->add(new Form_StaticText(
	'',
	$btnadd . '&emsp;' . $btncountry . $btnstate));
$section->add($group);

// Print Customization section
if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$action_txt = "Default: <strong>Disabled</strong>
			<br />For automatic rules, also set <strong>Firewall 'Auto' Rule Order</strong> on <strong>IP</strong>.
			<br />Guidelines:
			<div class=\"infoblock alert-info clearfix\">
				<dl>
					<dt><strong>Disabled</strong></dt><dd>This list is not used.</dd>
					<dt>Automatic rules</dt><dd><strong>Deny Inbound</strong>, <strong>Deny Outbound</strong> and <strong>Deny Both</strong> create block or reject rules.
						<strong>Permit Inbound</strong>, <strong>Permit Outbound</strong> and <strong>Permit Both</strong> create pass rules that take priority over Deny rules.
						<strong>Match Inbound</strong>, <strong>Match Outbound</strong> and <strong>Match Both</strong> create match rules that only log the traffic.</dd>
					<dt>Aliases only</dt><dd><strong>Alias Deny</strong>, <strong>Alias Permit</strong>, <strong>Alias Match</strong> and <strong>Alias Native</strong> create an <a href=\"/firewall_aliases.php\">alias</a> for use in your own rules.</dd>
				</dl>
				<p>Start your own rule descriptions with <code>pfb_</code> so the widget counts them. Do not use <code>pfB_</code>; pfBlockerNG removes rules with that prefix.</p>
			</div>";
}
else {
	$action_txt = "Default: <strong>Disabled</strong><br />Select <strong>Enable</strong> to activate this DNSBL group. Each feed's <strong>Action</strong> then decides how its domains are used: <strong>Deny</strong> blocks them; <strong>Permit</strong> allows them over ordinary feed blocks. <strong>Custom List</strong> entries, <strong>DNSBL Whitelist</strong>, <strong>Regex List</strong>, blocks from your settings and rules marked <code>\$important</code> still take precedence.";
}

$form->add($section);

$section = new Form_Section('Settings');
$section->addInput(new Form_Select(
	'action',
	'Action',
	$pconfig['action'],
	$options_action
))->setHelp($action_txt)
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'cron',
	'Update Frequency',
	$pconfig['cron'],
	$options_cron
))->setHelp('Default: <strong>Never</strong><br />'
		. 'Choose how often feeds are checked. Uses <strong>Default Schedule</strong> on <strong>General</strong> unless <strong>Override Default Schedule</strong> is enabled. <strong>Never</strong> skips scheduled checks.'
		. '<div class="infoblock"><p>With <strong>Never</strong>, a feed that has its list and its saved download is not downloaded again, unless you set <strong>Force download</strong> to <strong>All feeds</strong> or <strong>All downloadable data</strong> on <strong>Update</strong>.</p>'
		. ($gtype == 'dnsbl' ? '' : '<p>Countries are built again when new GeoIP data arrives, whatever you choose here.</p>') . '</div>')
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Checkbox(
	'schedule_override',
	'Override Default Schedule',
	'Enable',
	$pconfig['schedule_override'] === 'on',
	'on'
))->setHelp('Use a custom schedule for this feed group. Otherwise <strong>Default Schedule</strong> on <strong>General</strong> applies.')
	  ->setAttribute('data-pfb-schedule-override', 'true');

$schedule_group = new Form_Group('Schedule');
$schedule_weekday = new Form_Select('schedule_weekday', 'Weekday', $pconfig['schedule_weekday'], $options_schedule_weekday);
$schedule_hour = new Form_Select('schedule_hour', 'Hour', $pconfig['schedule_hour'], $options_schedule_hour);
$schedule_minute = new Form_Select('schedule_minute', 'Minute', $pconfig['schedule_minute'], $options_schedule_minute);
if ($pconfig['schedule_override'] !== 'on' || $pconfig['cron'] !== 'Weekly') {
	$schedule_weekday->setAttribute('disabled', 'disabled');
}
if ($pconfig['schedule_override'] !== 'on') {
	$schedule_hour->setAttribute('disabled', 'disabled');
	$schedule_minute->setAttribute('disabled', 'disabled');
}
$schedule_group->add($schedule_weekday)->setWidth(3);
$schedule_group->add($schedule_hour)->setWidth(2);
$schedule_group->add($schedule_minute)->setWidth(2);
$section->add($schedule_group);

$section->addInput(new Form_Select(
	'sort',
	'Auto-Sort Header field',
	$pconfig['sort'],
	$options_sort
))->setHelp('Automatic sorting of the <strong>Header/Label</strong> field, grouped by the <strong>State</strong> setting (<strong>ON</strong>/<strong>OFF</strong>).')
  ->setAttribute('style', 'width: auto');

if ($gtype == 'ipv4' || $gtype == 'ipv6') {

	$section->addInput(new Form_Select(
		'aliaslog',
		'Enable Logging',
		$pconfig['aliaslog'],
		$options_aliaslog
	))->setHelp('Default: <strong>Enabled</strong><br />Select - Logging to Status: System Logs: FIREWALL ( Log )<br />'
		. 'This can be overridden by <strong>Force Global IP Logging</strong> on <strong>IP</strong>.')
	  ->setAttribute('style', 'width: auto');

	$section->addInput(new Form_Select(
		'stateremoval',
		'States Removal',
		$pconfig['stateremoval'],
		$options_stateremoval
	))->setHelp('With <strong>Kill States</strong> on <strong>IP</strong> enabled, you can disable states removal for this alias.');

	$form->add($section);

	// Print Advanced Firewall Rule Settings (Inbound and Outbound) section
	foreach (array( 'In' => 'Source', 'Out' => 'Destination') as $adv_mode => $adv_type) {

		$advmode = strtolower($adv_mode);

		$section = new Form_Section("Advanced {$adv_mode}bound Firewall Rule Settings", "adv{$advmode}boundsettings", COLLAPSIBLE|SEC_CLOSED);
		$section->addInput(new Form_StaticText(
			NULL,
			'By default, ' . strtolower($adv_mode) . 'bound automatic rules use any port, any protocol, any '
			. (($adv_type == 'Source') ? 'destination' : 'source') . ' and any gateway. '
			. "The settings in this section customize the {$advmode}bound automatic rules."));

		$section->addInput(new Form_Checkbox(
			'autoaddrnot_' . $advmode,
			"Invert {$adv_type}",
			NULL,
			pfb_cfg_toggle_read($pconfig['autoaddrnot_' . $advmode]) === PfbToggle::On,
			'on'
		))->setHelp("Option to invert the sense of the match. ie - Not (!) {$adv_type} Address(es)");

		$group = new Form_Group("Custom DST Port");
		$group->add(new Form_Checkbox(
			'autoports_' . $advmode,
			'Custom DST Port',
			NULL,
			pfb_cfg_toggle_read($pconfig['autoports_' . $advmode]) === PfbToggle::On,
			'on'
		))->setHelp('Enable')
		  ->setWidth(2);

		$group->add(new Form_Input(
			'aliasports_' . $advmode,
			'Custom Port',
			'text',
			$pconfig["aliasports_{$advmode}"]
		))->setHelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=port">Add or edit aliases</a><br />'
				. 'Do not enter port numbers directly.<br />Do not use <code>pfB_</code> in the port alias name.<br />Must be a Port-type alias.')
		  ->setWidth(8);
		$section->add($group);

		if ($adv_type == 'Source') {
			$custom_location = 'Destination';
		} else {
			$custom_location = 'Source';
		}

		$group = new Form_Group("Custom {$custom_location}");
		$group->add(new Form_Checkbox(
			'autoaddr_' . $advmode,
			"Custom {$custom_location}",
			NULL,
			pfb_cfg_toggle_read($pconfig["autoaddr_{$advmode}"]) === PfbToggle::On,
			'on'
		))->setHelp('Enable')->setWidth(1);

		$group->add(new Form_Checkbox(
			'autonot_' . $advmode,
			NULL,
			NULL,
			pfb_cfg_toggle_read($pconfig["autonot_{$advmode}"]) === PfbToggle::On,
			'on'
		))->setHelp('Invert')->setWidth(1);

		$group->add(new Form_Input(
			'aliasaddr_' . $advmode,
			"Custom {$custom_location}",
			'text',
			$pconfig['aliasaddr_' . $advmode]
		))->sethelp('<a target="_blank" rel="noopener noreferrer" href="/firewall_aliases.php?tab=ip">Add or edit aliases</a><br />'
			. 'Do not enter addresses directly.<br />Do not use <code>pfB_</code> in the address-type (Host/Network/URL/URL Table) alias name.<br />'
			. "Select <strong>Invert</strong> to invert the sense of the match: Not (!) {$custom_location} Address(es).<br />Must be an address-type (Host, Network, URL or URL Table) alias.")
		  ->setWidth(8);
		$section->add($group);

		$group = new Form_Group('Custom Protocol');
		$group->add(new Form_Select(
			'autoproto_' . $advmode,
			NULL,
			$pconfig['autoproto_' . $advmode],
			$options_autoproto_in
		))->setHelp("<strong>Default: Any</strong><br />Select the Protocol used for {$adv_mode}bound Firewall Rule(s).<br />"
				. "<span class=\"text-danger\"><strong>Warning:</strong></span> Do not use 'Any' with <strong>Advanced {$adv_mode}bound Firewall Rule Settings</strong>; it bypasses these settings.");
		$section->add($group);

		$group = new Form_Group('Custom Gateway');
		$group->add(pfb_name_select(
			'agateway_' . $advmode,
			NULL,
			(string) $pconfig['agateway_' . $advmode],
			$options_agateway_in
		))->setHelp('Select alternate Gateway or keep \'default\' setting.');

		$section->add($group);
		$form->add($section);
	}
}

if ($gtype == 'dnsbl') {

	$section->addInput(new Form_Select(
		'order',
		'Group Order',
		$pconfig['order'],
		$options_order
	))->setHelp('Default: <strong>Default</strong><br />'
			. 'When set to <strong>Primary</strong>, this DNSBL group is processed before all other DNSBL groups and categories.')
	  ->setAttribute('style', 'width: auto');

	$log_text = '<p><strong>Default</strong> inherits <strong>Global Logging/Blocking Mode</strong> from <strong>DNS</strong> &gt; <strong>DNSBL</strong>. New DNSBL groups start on <strong>Default</strong>. '
			. 'When <strong>Global Application Mode</strong> is <strong>Override</strong>, the global mode applies instead and this choice is kept for later.</p>'
			. pfb_dnsbl_mechanism_help()
			. '<p>Logged blocks appear on <strong>Reports</strong> &gt; <strong>Alerts</strong>; no-logging modes only count them. Changes take effect when saved changes are applied.</p>';

	$section->addInput(new Form_Select(
		'logging',
		'Logging/Blocking Mode',
		$pconfig['logging'],
		$options_logging
	))->setHelp($log_text)
	  ->setAttribute('style', 'width: auto');

	$section->addInput(new Form_Checkbox(
		'filter_top1m',
		'TOP1M Whitelist',
		'Enable',
		pfb_cfg_toggle_read($pconfig['filter_top1m']) === PfbToggle::On,
		'on'
	))->setHelp('When <strong>TOP1M</strong> is enabled on <strong>DNS</strong> &gt; <strong>DNSBL</strong>, this group no longer blocks a name in the TOP1M list or its <code>www.</code> form; deeper subdomains stay blocked. '
			. 'Groups without this box still block those names. This group\'s <strong>Custom List</strong> entries follow this box, and the <strong>DNSBL Whitelist</strong> always takes precedence. '
			. 'Settings saved before a package upgrade apply after the next DNSBL update.');

	$form->add($section);
}

// Print Advanced Settings section
$section = new Form_Section('Advanced Settings', 'advancedtunable', COLLAPSIBLE|SEC_CLOSED);
$section->addInput(new Form_StaticText(
	NULL,
	'These are \'Advanced\' settings and are typically best left at Default settings!')
);

if ($gtype == 'ipv4') {

	$section->addInput(new Form_Select(
		'suppression_cidr',
		'Suppression CIDR Limit',
		$pconfig['suppression_cidr'],
		$options_suppression_cidr
	))->setHelp('When <strong>Suppression</strong> is enabled on <strong>IP</strong>, this limits the CIDR size for this whole IPv4 alias (excluding countries and <strong>Custom List</strong> entries).<br />'
		. 'Default: <strong>Disabled</strong> (uses <strong>Suppression CIDR Limit</strong> on <strong>IP</strong>)')
	  ->setAttribute('style', 'width: auto');
}

$section->addInput(new Form_Select(
	'srcint',
	'cURL Interface',
	$pconfig['srcint'],
	$options_srcint
))->setHelp('Download every feed in this group through this interface. Default: normal routing.')
  ->setAttribute('style', 'width: auto');

$form->add($section);

if ($gtype == 'ipv4' || $gtype == 'ipv6') {

	$custom_txt = '<p><strong>Custom List</strong> accepts one of two input types:</p>
			<ol>
				<li>IP addresses and CIDRs, entered directly.</li>
				<li>Domain names or AS numbers, converted to addresses at update time. Select <strong>Enable Domain/AS</strong> for this mode; AS numbers need <strong>ASN IPinfo Token</strong> on <strong>IP</strong>.</li>
			</ol>
			<p>In a Deny group with <strong>Suppression</strong> enabled on <strong>IP</strong>, <strong>Enable Domain/AS</strong> keeps no private, reserved or suppressed address. To block such an address, enter it directly in the <strong>Custom List</strong> of a Deny group without <strong>Enable Domain/AS</strong>.</p>' . $alias_roles;
}
else {
	$custom_txt = '<p>Enter one domain per line; add <code># comment</code> after an entry. Put regular expressions in <strong>Regex List</strong> on <strong>DNS</strong> &gt; <strong>DNSBL</strong>.</p>';
}

$custom_txt = '<div id="Customlist"></div>' . $custom_txt;

// Print Custom List TextArea section
// issue #1872: the heading is user-facing text, so it reads "Custom List" -- "Custom_List"
// is the code-level spelling. The section ID is derived from $type, not from this title,
// so the #Customlist anchor that pfblockerng_category.php and pfblockerng_alerts.php link
// to is unaffected.
$section = new Form_Section("{$type} Custom List", str_replace(' ', '', $type) . 'customlist', COLLAPSIBLE|SEC_CLOSED);
$section->addInput(new Form_StaticText(
	NULL,
	$custom_txt));

if ($gtype == 'ipv4' || $gtype == 'ipv6') {
	$section->addInput(new Form_Checkbox(
		'whois_convert',
		'Enable Domain/AS',
		NULL,
		pfb_cfg_toggle_read($pconfig['whois_convert']) === PfbToggle::On,
		'on'
	));
}

// issue #1873: the "#Custom" anchor that used to live here was its own Form_StaticText,
// so it rendered as an empty .form-group -- invisible except for the bottom border the
// theme puts on every row, which drew a separator with nothing above it. Nothing in the
// package ever linked to "#Custom" (the Alerts and Category pages both target
// "#Customlist", added to $custom_txt above), so the row is gone rather than relocated.
//
// The explicit width is load-bearing: col-sm-12 on the control itself contributes 15px of
// horizontal padding at desktop widths, and BELOW Bootstrap's sm breakpoint the class
// stops applying at all, leaving the textarea at its default ~20-column size -- 192px
// inside a 378px column on a phone. This matches the DNSBL Regex List field, which
// already carried width: 100% and never showed the defect.
$section->addInput(new Form_Textarea(
	'custom',
	'',
	$pconfig['custom']
))->removeClass('form-control')
  ->addClass('row-fluid col-sm-12')
  ->setAttribute('rows', '30')
  ->setAttribute('wrap', 'off')
  ->setAttribute('style', 'width: 100%');

$form->add($section);
print ($form);

if ($gtype == 'dnsbl') {
	print_callout('<p>Saved changes are applied automatically at a schedule check, normally within 15 minutes while pfBlockerNG is enabled. '
			. 'To apply them now, open <a href="/pfblockerng/pfblockerng_update.php">Update</a>, set <strong>Run Scope</strong> to <strong>DNSBL</strong> or <strong>Both</strong>, then use <strong>Run Now</strong>.</p>
			<p>DNSBL Category feeds are processed first, followed by the DNSBL groups. Set <strong>Group Order</strong> to <strong>Primary</strong> to process a group first.</p>');
}
else {
	print_callout('<p>Saved changes are applied automatically at a schedule check, normally within 15 minutes while pfBlockerNG is enabled. '
			. 'To apply them now, open <a href="/pfblockerng/pfblockerng_update.php">Update</a>, set <strong>Run Scope</strong> to <strong>IP</strong> or <strong>Both</strong>, then use <strong>Run Now</strong>.</p>');
}

?>
<?php $pfb_category_editor = pfb_category_editor_render($pfb_syntaxhl_on, (string) ($rowdata[$rowid]['sort'] ?? '')); ?>
<?=$pfb_category_editor['asset']?>
<script type="text/javascript">
//<![CDATA[

var gtype = "<?=$gtype?>";
var pagetype = null;

if (gtype == 'ipv4' || gtype == 'ipv6') {

	var pagetype = 'advanced';

	var action = "<?=$action;?>";
	var atype = <?=json_encode($atype, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);?>;

	// Auto-Complete for Adv. In/Out Address Select boxes
	var plist = "<?=$ports_list?>";
	var portsarray = plist.split(',');
	var nlist = "<?=$networks_list?>";
	var networksarray = nlist.split(',');

	// GeoIP ISOs Auto-Complete for Source (URL) field lookup
	var geoip = <?=json_encode($geoip_isos, JSON_HEX_TAG | JSON_HEX_AMP)?>;
	var geoiparray = geoip.split(',');
}
else if (gtype == 'dnsbl') {
	var pagetype = 'dnsbl';
}

// issue #1875 step 2b: plain-list field shares the regex page's CM6 bundle; mountLists
// skips absent ids. Own events.push, OUTSIDE the no-sort conditional below -- the
// 'custom' textarea renders in every sort mode and for new groups (no rowid).
events.push(function() {
<?=$pfb_category_editor['mount']?>
});

events.push(function() {
	function syncScheduleControls() {
		var enabled = $('#schedule_override').is(':checked');
		var weekly = $('#cron').val() === 'Weekly';
		$('#schedule_hour, #schedule_minute').prop('disabled', !enabled);
		$('#schedule_weekday').prop('disabled', !enabled || !weekly);
	}
	$('#schedule_override, #cron').on('change', syncScheduleControls);
	syncScheduleControls();
});

<?php if ($gtype == 'ipv4' || $gtype == 'ipv6') { ?>
// Issue #6124: a row is a feed or a country for good, and the Update Frequency shows only where something follows it
events.push(function() {
	var rows = '#sourcedefinitions .repeatable';
	function syncEntries() {
		var shown = pfb_entry_choices($(rows).map(function() {
			var country = $(this).find('[id^=format-]').val() === 'geoip';
			$(this).find('[id^=credential-], [id^=catalog_source-]').parent().toggle(!country);
			return {format: $(this).find('[id^=format-]')[0], state: $(this).find('[id^=state-]')[0], url: $(this).find('[id^=url-]')[0]};
		}).get(), $('#whois_convert').is(':checked'));
		$('#cron, #schedule_override, #schedule_weekday, #schedule_hour, #schedule_minute').closest('.form-group').toggle(shown);
	}
	function become(row, format) {
		row.find('[id^=format-]').val(format);
		row.find('[id^=url-], [id^=header-]').val('');
		row.find('[id^=state-]').val('Enabled').css({'background-color': '', 'color': ''});
		row.find('[id^=credential-]').val('').change();
		pfb_autocomplete_function(row.find('[id^=format-]'), true);
		syncEntries();
	}
	$('#sourcedefinitions').on('change', '[id^=url-]', syncEntries);
	$('#whois_convert').on('change', syncEntries);
	$('#addrow').click(function() {	// after pfSense's add_row, which cloned the last row
		if ($(rows).eq(-2).find('[id^=format-]').val() === 'geoip') {
			become($(rows).last(), 'auto');
		}
		syncEntries();
	});
	$('#pfb_addcountry').click(function() {
		var last = $(rows).last();
		if (last.find('[id^=format-]').val() === 'geoip' || last.find('[id^=url-]').val() !== '' || last.find('[id^=header-]').val() !== '') {
			$('#addrow').click();
		}	// else the empty row that a group starts with
		become($(rows).last(), 'geoip');
	});
	// Once pfSense's own handler has removed the row; captured, as a removed row's click does not bubble to here
	document.addEventListener('click', function(e) {
		if (e.target.closest('[id^=deleterow]')) {
			setTimeout(syncEntries);
		}
	}, true);
	syncEntries();
});
<?php } ?>

<?php if ($pfb_show_credentials) { ?>
// Issue #4983: the authentication and header columns show only beside a selected credential set, without one they are empty; each kind of
// authentication shows its own fields
events.push(function() {
	function syncCredentials() {
		var row = $(this).closest('.form-group');
		var set = row.find('[id^=credential-]').val();
		var auth = row.find('[id^=auth-]');
		if (set === '') {
			auth.val('none');
			row.find('[id^=basic_], [id^=bearer-], [id^=headers-]').val('');
		}
		row.find('[id^=auth-], [id^=headers-]').parent().toggle(set !== '');
		row.find('[id^=basic_]').parent().toggle(auth.val() === 'basic');
		row.find('[id^=bearer-]').parent().toggle(auth.val() === 'bearer');
	}
	$('#sourcedefinitions [id^=credential-]').each(syncCredentials);
	$('#sourcedefinitions').on('change', '[id^=credential-], [id^=auth-]', syncCredentials);
	$('#addrow').click(function() {	// after pfSense's add_row, which cloned the last row's selection
		$('#sourcedefinitions .repeatable').last().find('[id^=credential-]').val('').each(syncCredentials);
	});
});
<?php } ?>

<?php if ($pfb_show_catalog) { ?>
// Issue #5692: a feed with the catalog's source shows it, and no other can be entered beside it. A row added with Add is not of the catalog.
events.push(function() {
	var without = <?=json_encode(PFB_CORE_FEED_FORMATS_WITHOUT_SET)?>;	// the formats that are no download take no source from the catalog
	function lockSource(row, on) {
		row.find('[id^=url-], [id^=basic_], [id^=bearer-], [id^=headers-]').prop('readonly', on);
		row.find('[id^=credential-], [id^=auth-]').prop('disabled', on);
	}
	function syncSource() {
		var row = $(this).closest('.form-group');
		var select = row.find('[id^=catalog_source-]');
		if (select.length === 0) {
			return;
		}
		if (without.includes(row.find('[id^=format-]').val())) {
			select.val(select.find('option[value^="own:"]').val());
		}
		var on = !select.val().startsWith('own:');
		if (on) {
			$.each(select.data('source') || {}, function(column, value) {
				row.find('[id^=' + column + '-]').val(value);
			});
			row.find('[id^=credential-]').change();
		}
		lockSource(row, on);
	}
	$('#sourcedefinitions [id^=catalog_source-]').each(syncSource);
	$('#sourcedefinitions').on('change', '[id^=catalog_source-], [id^=format-]', syncSource);
	$('form').on('submit', function() {	// a disabled selection is not posted, and a save without Core may have a catalog that lacks the feed
		$('#sourcedefinitions').find('[id^=credential-], [id^=auth-]').prop('disabled', false);
	});
	$('#addrow').click(function() {
		var row = $('#sourcedefinitions .repeatable').last();
		row.find('[id^=catalog_source-]').parent().remove();
		row.find('option[value^="catalog:"]').remove();
		lockSource(row, false);
	});
});
<?php } ?>

<?php if ($pfb_show_scripts) { ?>
// Issue #5976: a row added with Add has no script; pfSense's add_row cloned the last row's
events.push(function() {
	$('#addrow').click(function() {
		$('#sourcedefinitions .repeatable').last().find('[id^=script_]').val('');
	});
});
<?php } ?>

<?php if (($rowdata[$rowid]['sort'] ?? '') == 'no-sort') { ?>
// ADR-63: staged reorder via shared component; renumber() keeps field names positional
var pfb_drag_enabled = <?=config_path_enabled('system/webgui', 'roworderdragging') ? 'false' : 'true';?>;

function pfb_gutter_refresh() {
	$('#sourcedefinitions .panel-body .form-group.repeatable').each(function(i) {
		var n = i + 1;
		$(this).find('.pfb-gutter').html((n < 10 ? '&nbsp; ' : '') + n);
	});
}

// issue #1209: core delete_row() binds directly on the button and removes it
// synchronously -- a container-delegated handler misses the row. Bind
// directly, rebinding after every add_row() clone (clone() copies no handlers).
function pfb_gutter_bind_delete() {
	$('#sourcedefinitions .panel-body [id^=deleterow]').off('click.pfbGutter').on('click.pfbGutter', function() {
		pfb_gutter_refresh();
	});
}

events.push(function() {
	pfb_reorder_init('#sourcedefinitions .panel-body', '.form-group.repeatable', function() {
		renumber();
		pfb_gutter_refresh();
	}, pfb_drag_enabled);

	$('#addrow').click(function() {
		renumber();
		pfb_gutter_refresh();
		pfb_gutter_bind_delete();
	});
	pfb_gutter_bind_delete();
});
<?php } ?>

//]]
</script>
<?=pfb_category_edit_js_asset_render()?>
<?php include('foot.inc');?>
