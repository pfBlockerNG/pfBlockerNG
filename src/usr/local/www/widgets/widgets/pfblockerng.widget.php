<?php
/*
 * pfblockerng.widget.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Originally based Upon pfBlocker
 * Copyright (c) 2011 Thomas Schaefer
 * Copyright (c) 2011 Marcello Coutinho
 * All rights reserved.
 *
 * Adapted From snort_alerts.widget.php
 * Copyright (c) 2016 Bill Meeks
 * All rights reserved.
 *
 * Javascript and Integration modifications by J. Nieuwenhuizen and J. Van Breedam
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

$nocsrf = TRUE;
$pfb_widget_pkg_include = '/usr/local/pkg/pfblockerng/pfblockerng.inc';
if (!file_exists($pfb_widget_pkg_include)) {
	$pfb_widget_pkg_include = dirname(__DIR__, 3) . '/pkg/pfblockerng/pfblockerng.inc';
}
@require_once($pfb_widget_pkg_include);
@require_once('guiconfig.inc');
$pfb_widget_include = '/usr/local/www/widgets/include/widget-pfblockerng.inc';
if (!file_exists($pfb_widget_include)) {
	$pfb_widget_include = dirname(__DIR__) . '/include/widget-pfblockerng.inc';
}
@require_once($pfb_widget_include);

pfb_global();

// Image source definition
$pfb['down']	= '<i class="fa-solid fa-turn-down" title="' . pfb_text_html('widget.icon.no_rules') . '"></i>';
$pfb['up']	= '<i class="fa-solid fa-turn-up text-success" title="' . pfb_text_html('widget.icon.rules') . '"></i>';
$pfb['err']	= '<i class="fa-solid fa-minus-circle text-danger" title="' . pfb_text_html('widget.icon.no_tables') . '"></i>';

// Widget customizations
$wglobal_array = array ('popup' => 'off', 'sortcolumn' => 'none', 'sortmix' => 'off', 'sortdir' => 'asc',
			'maxfails' => 3, 'maxheight' => 2500, 'clearip' => 'never', 'cleardnsbl' => 'never', 'show_agg' => 'off');

$pfb['wglobal'] = PfbConfig::readSection('installedpackages/pfblockerngglobal');
foreach ($wglobal_array as $type => $value) {
	$pfb[$type] = ($pfb['wglobal']['widget-' . "{$type}"] ?? '') ?: $value;
}

if ($_GET) {

	// Called by Ajax to update failed download contents
	if (!empty($_GET['getNewFailed'])) {
		pfBlockerNG_get_failed();
		return;
	}

	// Called by Ajax to update widget contents
	elseif (!empty($_GET['getNewWidget'])) {
		$pfb_table = pfBlockerNG_get_header('js');
		pfb_widget_table_call($pfb_table, 'js');
		return;
	}
}

if ($_POST) {

	// Save widget customizations
	// issue #1050: $nocsrf=TRUE means csrf-magic never runs here -- gate the mutation itself.
	// issue #1064: per-field reads use ?? '' -- a crafted POST (or an unchecked checkbox) omits keys.
	if (pfb_widget_post_guard($_POST, $_SERVER, 'pfb_submit')) {
		$pfb['wglobal']['widget-popup']			= pfb_filter($_POST['pfb_popup'] ?? '', PFB_FILTER_ON_OFF, 'widget');
		$pfb['wglobal']['widget-sortmix']		= pfb_filter($_POST['pfb_sortmix'] ?? '', PFB_FILTER_ON_OFF, 'widget');
		$pfb['wglobal']['widget-show_agg']		= pfb_filter($_POST['pfb_show_agg'] ?? '', PFB_FILTER_ON_OFF, 'widget');
		// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
		config_set_path('installedpackages/pfblockerngglobal/widget-popup', $pfb['wglobal']['widget-popup']);
		// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
		config_set_path('installedpackages/pfblockerngglobal/widget-sortmix', $pfb['wglobal']['widget-sortmix']);
		// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
		config_set_path('installedpackages/pfblockerngglobal/widget-show_agg', $pfb['wglobal']['widget-show_agg']);

		if (in_array($_POST['pfb_sortcolumn'] ?? '', array('none', 'alias', 'count', 'packets', 'update'))) {
			$pfb['wglobal']['widget-sortcolumn']	= $_POST['pfb_sortcolumn'];
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_set_path('installedpackages/pfblockerngglobal/widget-sortcolumn', $pfb['wglobal']['widget-sortcolumn']);
		}
		if (in_array($_POST['pfb_sortdir'] ?? '', array('asc', 'des'))) {
			$pfb['wglobal']['widget-sortdir']	= $_POST['pfb_sortdir'];
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_set_path('installedpackages/pfblockerngglobal/widget-sortdir', $pfb['wglobal']['widget-sortdir']);
		}
		if (in_array($_POST['pfb_clearip'] ?? '', array('never', 'daily', 'weekly'))) {
			$pfb['wglobal']['widget-clearip']	= $_POST['pfb_clearip'];
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_set_path('installedpackages/pfblockerngglobal/widget-clearip', $pfb['wglobal']['widget-clearip']);
		}
		if (in_array($_POST['pfb_cleardnsbl'] ?? '', array('never', 'daily', 'weekly'))) {
			$pfb['wglobal']['widget-cleardnsbl']	= $_POST['pfb_cleardnsbl'];
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_set_path('installedpackages/pfblockerngglobal/widget-cleardnsbl', $pfb['wglobal']['widget-cleardnsbl']);
		}
		// Whole numbers in range only, stored as the parsed integer: never the POST string
		$pfb_maxfails = $_POST['pfb_maxfails'] ?? NULL;
		if (is_string($pfb_maxfails) && ctype_digit($pfb_maxfails) && $pfb_maxfails > 0 && $pfb_maxfails < 100) {
			$pfb['wglobal']['widget-maxfails']	= (string) (int) $pfb_maxfails;
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_set_path('installedpackages/pfblockerngglobal/widget-maxfails', $pfb['wglobal']['widget-maxfails']);
		}
		$pfb_maxheight = $_POST['pfb_maxheight'] ?? NULL;
		if (is_string($pfb_maxheight) && ctype_digit($pfb_maxheight) && $pfb_maxheight > 0 && $pfb_maxheight < 10000) {
			$pfb['wglobal']['widget-maxheight']	= (string) (int) $pfb_maxheight;
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_set_path('installedpackages/pfblockerngglobal/widget-maxheight', $pfb['wglobal']['widget-maxheight']);
		}

		// Remove old settings
		if (isset($pfb['wglobal']['widget-maxpivot'])) {
			unset($pfb['wglobal']['widget-maxpivot']);
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_del_path('installedpackages/pfblockerngglobal/widget-maxpivot');
		}
		unset($pfb['wglobal']['widget-dnsblquery']);
		// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
		config_del_path('installedpackages/pfblockerngglobal/widget-dnsblquery');

		if (!pfb_dns_config_write_failed(write_config('pfBlockerNG: Saved Widget customizations via Dashboard'))) {
			pfb_core_settings_changed(NULL, TRUE);	// Core decides the counter lane from these cadences; outside any lock, and a failure never undoes the save
			header("Location: /");
			exit(0);
		}
		// the dashboard renders this widget, which says so below; pfSense denies "/?" to a user who may only open index.php
		header("Location: /index.php?pfb_widget_not_saved=1");
		exit(0);
	}

	// Clear widget Failed downloads
	// issue #1050: $nocsrf=TRUE means csrf-magic never runs here -- gate the mutation itself.
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngack')) {
		exec("{$pfb['sed']} -i '' 's/FAIL/Fail/g' /var/log/pfblockerng/error.log");
		// issue #999: ADR-61 moved the reporting list to the sync-status ledger --
		// close the entries it actually reads, not just the retired error.log.
		pfBlockerNG_clearfailed($pfb['outpostdir']);
		// issue #4257: and the Core Updater's retry counts, so the next Update fetches a cleared feed instead of skipping it
		$failure = pfb_reset_feed_failures('pfb_core_call');
		if ($failure !== NULL) {
			pfb_logger("\n Clear Failed Downloads: the Core Updater's retry counts were not reset: {$failure}\n", 1);
		}
		header("Location: /");
		exit(0);
	}

	// Clear widget IP/DNSBL Packet Counts. Core holds the DNS counters: a clear it did not do is said on the dashboard, as a refused save is
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngclearall')) {
		header('Location: ' . (pfb_counters_clear(TRUE, TRUE) === NULL ? '/' : '/index.php?pfb_widget_not_cleared=1'));
		exit(0);
	}

	// Clear widget IP Packet Counts
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngclearip')) {
		header('Location: ' . (pfb_counters_clear(TRUE, FALSE) === NULL ? '/' : '/index.php?pfb_widget_not_cleared=1'));
		exit(0);
	}

	// Clear widget DNSBL Packet Counts
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngcleardnsbl')) {
		header('Location: ' . (pfb_counters_clear(FALSE, TRUE) === NULL ? '/' : '/index.php?pfb_widget_not_cleared=1'));
		exit(0);
	}
}


// Collect all pfBlockerNG statistics
function pfBlockerNG_update_table() {
	global $pfb;
	$pfb_table = $pfb_dtable = array();
	$pfb['pfctlerr'] = FALSE;

	// Reveal the ADR-11 aggregate aliases only when the widget setting opts in.
	$show_agg = (($pfb['show_agg'] ?? 'off') == 'on');

	/* Alias Table Definitions -	'update'	- Last Updated Timestamp
					'rule'		- Total number of Firewall rules per alias
					'count'		- Total Line Count per alias
					'packets'	- Total number of pf packets per alias
					'type'		- Rule type - block|reject|pass|match; DNSBL marks a dnsbl-table row (its group)
					'id'		- Alias key value				*/

	// Issue #2645: one pfctl -vvsTables parse. Count from Addresses.
	// Update stays file mtime. Packets stay pfSense_get_pf_rules() below.
	$ip_ph = pfb_ip_placeholder();
	$pfb_saw = FALSE;
	$crowdsec_count = array();
	foreach (pfb_pfctl_tables_parse(pfb_pfctl_tables_raw()) as $pfb_alias => $info) {
		if (in_array($pfb_alias, PFB_CROWDSEC_TABLES, TRUE)) {
			$crowdsec_count[$pfb_alias] = $info['addresses'];
			continue;
		}
		if (!str_starts_with($pfb_alias, 'pfB_')) {
			continue;
		}
		$pfb_saw = TRUE;
		if (pfb_widget_alias_hidden($pfb_alias, $show_agg)) {
			continue;
		}
		$alias_file = "{$pfb['aliasdir']}/{$pfb_alias}.txt";
		$mtime_raw = pfb_file_mtime($alias_file);
		$mtime = ($mtime_raw !== FALSE) ? date('Y-m-d H:i:s', (int) $mtime_raw) : '';
		// ip_ph is loaded into the pf table, so Addresses includes it.
		// Padded-empty (Addresses==1, placeholder-only file) shows 0.
		$family = str_ends_with($pfb_alias, '_v6') ? 'v6' : 'v4';
		$placeholder = pfb_placeholder_for_family($ip_ph, $family);
		$count = pfb_widget_alias_display_count($info['addresses'], $alias_file, $placeholder);
		$pfb_table[$pfb_alias] = array(
			'count'		=> $count,
			'img'		=> $pfb['down'],
			'update'	=> $mtime,
			'rule'		=> 0,
			'packets'	=> 0,
		);
	}
	if (!$pfb_saw) {
		$pfb['pfctlerr'] = TRUE;
	}

	// #4161: both CrowdSec bouncer tables after the aliases, while it should run; a table it has not created yet holds nothing.
	// No alias file, so no update time.
	$crowdsec_rules = array();
	if (pfb_crowdsec_should_run()) {
		$crowdsec_rules = pfb_crowdsec_widget_rules();
		foreach (PFB_CROWDSEC_TABLES as $table) {
			$pfb_table[$table] = array('count' => $crowdsec_count[$table] ?? 0, 'img' => $pfb['down'], 'update' => '', 'rule' => 0, 'packets' => 0);
		}
	}

	// Determine if firewall rules are defined
	// foreign section: filter/rule is a pfSense core section, not in registry
	$pfb_filter_rules = array_merge(config_get_path('filter/rule', []), $crowdsec_rules);

	if (!empty($pfb_filter_rules)) {
		// A failed pf read can return a non-array; the helper's array type would TypeError.
		$pfb_pf_rules = pfSense_get_pf_rules();
		foreach (pfb_rule_alias_packets($pfb_filter_rules, is_array($pfb_pf_rules) ? $pfb_pf_rules : []) as $pfb_alias => $pfb_agg) {
			if ($pfb_agg['rule'] > 0) {
				$pfb_table[$pfb_alias]['img'] = $pfb['up'];
				$pfb_table[$pfb_alias]['rule'] = $pfb_agg['rule'];
				$pfb_table[$pfb_alias]['type'] = $pfb_agg['type'];
			}
			$pfb_table[$pfb_alias]['packets'] = ($pfb_table[$pfb_alias]['packets'] ?? 0) + $pfb_agg['packets'];
		}
	}

	// Collect pfB Alias ID for popup
	// foreign section: aliases/alias is a pfSense core section, not in registry
	foreach (config_get_path('aliases/alias', []) as $key => $alias) {
		if (isset($pfb_table[$alias['name']])) {
			$pfb_table[$alias['name']]['id'] = $key;
		}
	}

	// DNSBL collect statistics, from Core (GetDNSBLStats, issue #4449)
	if (pfb_dnsbl_active()) {

		$pfb['dnsbl_missing'] = TRUE;	// Flag to indicate error message to user in widget
		$answer = pfb_core_call('GetDNSBLStats', [], NULL, PFB_CORE_PAGE_TIMEOUT);
		$groups = pfb_update_core_failure($answer) === NULL ? ($answer['body']['groups'] ?? NULL) : NULL;
		$pfb['dnsbl_core_down'] = !is_array($groups);	// Core did not answer: no database to rebuild
		if (is_array($groups)) {
			foreach ($groups as $res) {

				if ($res['entries'] == 'disabled') {
					$pfb_dtable[$res['groupname']] = array ('count' => 'disabled', 'img' => $pfb['down']);
				} else {
					if (!is_numeric($res['entries'])) {
						$res['entries'] = 0;
					}
					if (!empty(pfb_filter($res['groupname'], PFB_FILTER_WORD, 'widget'))) {
						$pfb_dtable[$res['groupname']] = array ('count' => $res['entries'], 'img' => $pfb['up']);
					}
				}
				$pfb_dtable[$res['groupname']]['update'] = pfb_iso_timestamp((string) $res['timestamp']);

				if (!is_numeric($res['counter'])) {
					$res['counter'] = 0;
				}

				$pfb_dtable[$res['groupname']]['packets']= "{$res['counter']}";
				$pfb_dtable[$res['groupname']]['type']   = 'DNSBL';

				unset($pfb['dnsbl_missing']);
			}
		}
	}

	// Sort tables per sort customization
	if ($pfb['sortcolumn'] != 'none') {
		$sortkey = $pfb['sortcolumn'];
		$ascending = ($pfb['sortdir'] == 'asc');

		// Descending compare (by key for 'alias', else by the $sortkey value column);
		// ascending is simply the reverse -- string keys survive array_reverse() untouched.
		$sort_table = static function (&$table) use ($sortkey, $ascending) {
			if (empty($table)) {
				return;
			}
			if ($sortkey === 'alias') {
				uksort($table, fn($a, $b) => strtolower($b) <=> strtolower($a));
			} elseif ($sortkey === 'update') {
				uasort($table, fn($a, $b) => strtotime($b[$sortkey]) <=> strtotime($a[$sortkey]));
			} else {
				uasort($table, fn($a, $b) => strtolower($b[$sortkey]) <=> strtolower($a[$sortkey]));
			}
			if ($ascending) {
				$table = array_reverse($table);
			}
		};

		if ($pfb['sortmix'] == 'on') {
			$pfb_table = array_merge($pfb_table, $pfb_dtable);
			$sort_table($pfb_table);
		} else {
			$sort_table($pfb_table);
			$sort_table($pfb_dtable);
		}
	}

	if ($pfb['sortcolumn'] == 'none' || $pfb['sortmix'] == 'off') {
		$pfb_table = array_merge($pfb_table, $pfb_dtable);
	}
	return $pfb_table;
}


// The PHP-owned ledger entries the "Clear Failed Downloads" icon may close: all but stage=apply. Issue #4599: an open
// ip/<table>/apply entry makes the next apply replace that table from its mirror, and the quarter-hour maintenance
// (pfblockerng_maintenance()) reads the DNSBL apply again only while dnsbl/dnsbl/apply is open; both close once the
// apply converges. The icon and the click share this rule.
function pfBlockerNG_dismissable(array $php_entries): array {
	return array_filter($php_entries, fn (array $e): bool => $e['stage'] !== 'apply');
}


// The icon's manual dismiss. issue #999: never touches the decider's ledger (Core reports it).
function pfBlockerNG_clearfailed($ledger_dir) {
	foreach (pfBlockerNG_dismissable(pfb_sync_status_list_open($ledger_dir)) as $entry) {
		pfb_sync_status_close($entry['facility'], $entry['item'], $entry['stage'], $ledger_dir);
	}
}


// Called on initial load and Ajax to update Failed download contents (Create href to Alias/Group editor)
function pfBlockerNG_get_failed() {
	global $pfb;
	$response = '';

	// ADR-61: ledger-driven -- merge PHP (both facilities) + Python-owned entries,
	// most-recently-touched first (the old grep's array_reverse equivalent).
	$php_entries = pfb_sync_status_list_open($pfb['outpostdir']);
	// Core's retry limit can need a reset even when the widget has no issue to dismiss.
	$show_clear = !empty($pfb['skipfeed']) || pfBlockerNG_dismissable($php_entries) !== [];
	$clear_text = $show_clear ? pfb_text_html('widget.failed.clear') : '';
	$clear = $show_clear ? "&emsp;<button type=\"button\" class=\"fa-regular fa-trash-can no-confirm\" style=\"background: none; border: 0; padding: 0;\" id=\"pfblockerngackicon\" title=\"{$clear_text}\" aria-label=\"{$clear_text}\"></button>" : '';
	$entries = array_merge($php_entries, pfb_py_sync_status_list_open(pfb_dns_core_status()['dnsbl']['ledger'] ?? NULL));
	usort($entries, fn ($a, $b) => $b['last_seen'] <=> $a['last_seen']);

	if (!empty($entries)) {

		$emheight = ($pfb['maxfails'] * 1.37) + 0.1;
		$response .= "\r";
		$response .= "<ol style=\"white-space: nowrap; text-overflow: ellipsis; max-height: {$emheight}em; overflow-y: scroll;\"><small>";

		$tab6 = "\t\t\t\t\t";
		$counter = 1;
		foreach ($entries as $entry) {
			$text = htmlspecialchars($entry['message']);

			// Built from the item, never from the free-text message. An item of Core's (issue #4471) that nothing stored answers is named by itself.
			$link = pfb_failed_item_link($entry['item']);
			if ($link !== NULL) {
				$final = '<a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($link[1]) . '">' . htmlspecialchars($link[0]) . "</a>: {$text}";
			} elseif (preg_match('#^(?:(?:feed|ip-set|ip-aggregate|dnsbl)/|(?:geoip|core-updater|pending-marker)$)#D', $entry['item'])) {
				$final = htmlspecialchars($entry['item']) . ": {$text}";
			} else {
				$final = $text;
			}

			$response .= "{$tab6}<li>{$final}" . ($counter === 1 ? $clear : '') . "</li>\n";
			$counter++;
		}
		$response .= "</small>
				</ol>";
	} else {
		// Print the version of the country database when failed downloads is null
		$response .= '&emsp;<small>' . htmlspecialchars(pfb_maxmind_version()) . '</small>' . $clear;
	}
	print ($response);
}


// Called on initial load and Ajax to update header contents
function pfBlockerNG_get_header($mode='') {
	global $pfb;
	$response = '';

	$pfb_table = pfBlockerNG_update_table();

	$pfb_table['stats'] = $pfb_table['counts'] = array();
	$pfb_ip_types = array_flip(array('Deny', 'Pass', 'Match'));

	if (!empty($pfb_table)) {
		foreach ($pfb_table as $pfb_alias => $values) {

			if (empty($values)) {
				continue;
			}

			// TODO: Split Deny evaluations into Block and Reject
			if (isset($values['type']) && ($values['type'] == 'Block' || $values['type'] == 'Reject')) {
				$values['type'] = 'Deny';
			}

			if (($values['type'] ?? '') === 'DNSBL') {
				if (!isset($pfb_table['stats']['DNSBL'])) {
					$pfb_table['stats']['DNSBL'] = 0;
				}
				if (!isset($pfb_table['counts']['DNSBL'])) {
					$pfb_table['counts']['DNSBL'] = 0;
				}

				if (is_numeric($values['packets'])) {
					$pfb_table['stats']['DNSBL']		+= $values['packets'];
				}
				if (is_numeric($values['count'])) {
					$pfb_table['counts']['DNSBL']		+= $values['count'];
				}
			}
			elseif (isset($pfb_ip_types[$values['type'] ?? ''])) {
				if (!isset($pfb_table['stats'][$values['type']])) {
					$pfb_table['stats'][$values['type']] = 0;
				}

				if (!isset($pfb_table['counts'][$values['type']])) {
					$pfb_table['counts'][$values['type']] = 0;
				}

				if (is_numeric($values['packets'])) {
					$pfb_table['stats'][$values['type']]	+= $values['packets'];
				}
				if (is_numeric($values['count'])) {
					$pfb_table['counts'][$values['type']]	+= $values['count'];
				}
			}
		}
	}

	foreach ($pfb_ip_types as $key => $itype) {
		if (!isset($pfb_table['stats'][$key])) {
			$pfb_table['stats'][$key] = 0;
		}
		if (!isset($pfb_table['counts'][$key])) {
			$pfb_table['counts'][$key] = 0;
		}
	}

	// Status indicator if pfBlockerNG is enabled/disabled
	if ($pfb['enable'] === PfbToggle::On) {
		$pfb_status	= 'fa-solid fa-check-circle text-success';
		$pfb_msg	= pfb_text('widget.status.active');

		// ADR-61: yellow on ANY open facility='ip' sync-status entry (dedup is
		// just one stage among several now, not a separately-coded branch).
		$pfb_ip_open = pfb_sync_status_list_open($pfb['outpostdir'], 'ip');
		if (!empty($pfb_ip_open)) {
			$pfb_status	= 'fa-solid fa-exclamation-circle text-warning';
			// Match on stage, not item: an admin-named alias literally called "dedup"
			// would otherwise be misclassified as the dedup-sanity sentinel entry.
			$pfb_ip_other	= array_filter($pfb_ip_open, fn ($entry) => $entry['stage'] !== 'dedup');
			$pfb_msg	= empty($pfb_ip_other)
				? pfb_text('widget.status.dedup')
				: pfb_text('widget.status.issues', array('count' => (string) count($pfb_ip_open)));
		}
	} else {
		$pfb_status = 'fa-solid fa-times-circle text-danger';
		$pfb_msg = pfb_text('widget.status.disabled');
	}

	$unbound_validate = pfb_unbound_py_host_running();

	// Status indicator if DNSBL is actively running
	if ($pfb['enable'] === PfbToggle::On && $pfb['pfb_dns'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On && $pfb['unbound_state'] === PfbToggle::On && $unbound_validate) {

		// ADR-61: yellow on ANY open facility='dnsbl' entry, merged PHP + Python ledgers.
		$pfb_dnsbl_open = array_merge(pfb_sync_status_list_open($pfb['outpostdir'], 'dnsbl'), pfb_py_sync_status_list_open(pfb_dns_core_status()['dnsbl']['ledger'] ?? NULL));
		if (!empty($pfb_dnsbl_open)) {
			$dnsbl_status	= 'fa-solid fa-exclamation-circle text-warning';
			$dnsbl_msg	= pfb_text('widget.dnsbl.status.issues', array('count' => (string) count($pfb_dnsbl_open)));
		} else {
			$dnsbl_status	= 'fa-solid fa-check-circle text-success';
			$dnsbl_msg	= pfb_text('widget.dnsbl.status.active');
		}
	} else {
		$dnsbl_status		= 'fa-solid fa-times-circle text-danger';

		// ADR-61: disabled-with-errors wording, from the ledger (never py_error.log).
		$pfb_dnsbl_open = array_merge(pfb_sync_status_list_open($pfb['outpostdir'], 'dnsbl'), pfb_py_sync_status_list_open(pfb_dns_core_status()['dnsbl']['ledger'] ?? NULL));
		$dnsbl_msg = empty($pfb_dnsbl_open)
			? pfb_text('widget.dnsbl.status.disabled')
			: pfb_text('widget.dnsbl.status.disabled.errors');
	}

	// Collect folder/file counts
	$stats = array();
	$widget_head = 	array ( array (	'Deny'		=> '',
					'Pass'		=> '',
					'Match'		=> '',
					'Exempt'	=> ''),

				array (	'DNSBL'		=> '',
					'Queries'	=> '',
					'Percent'	=> '',
					'Whitelist'	=> ''));

	// The Resolver's queries and the clear stamps, from Core (GetResolverStats, issue #4449); none while Core does not answer
	$answer = pfb_core_call('GetResolverStats', [], NULL, PFB_CORE_PAGE_TIMEOUT);
	$resolver_stats = pfb_update_core_failure($answer) === NULL ? $answer['body'] : [];

	foreach ($widget_head as $key => $line) {
		foreach ($line as $type => $config_path) {

			$stats[$key][$type] = 0;
			if ($type == 'DNSBL') {
				if (!empty($pfb['dnsbl_core_down'])) {
					$stats[$key][$type] = pfb_text_html('widget.unknown');
					$dnsbl_unknown = pfb_text_html('widget.dnsbl.no_core');
				} elseif (isset($pfb['dnsbl_missing'])) {
					$stats[$key][$type] = pfb_text_html('widget.unknown');
					$dnsbl_unknown = '*** ' . pfb_text_html('widget.dnsbl.no_database') . ' ***';
				} else {
					$stats[$key][$type] = htmlspecialchars($pfb_table['stats']['DNSBL'] ?? '');
				}
			}

			elseif ($type == 'Exempt') {
				$stats[$key][$type] = number_format(pfb_exempt_count());
			}

			elseif ($type == 'Whitelist') {
				$stats[$key][$type] = number_format(count(pfb_whitelisted()));
			}

			elseif ($type == 'Queries') {
				$queries = $resolver_stats['resolver'][0] ?? [];
				$stats[$key][$type] = (is_numeric($queries['totalqueries'] ?? NULL) ? $queries['totalqueries'] : 0)
				    + (is_numeric($queries['queries'] ?? NULL) ? $queries['queries'] : 0);
			}

			elseif ($type == 'Percent') {
				if (is_numeric($stats[1]['DNSBL']) && $stats[1]['DNSBL'] > 0 && is_numeric($stats[1]['Queries']) && $stats[1]['Queries'] > 0) {
					$stats[$key][$type] = number_format( min( ($stats[1]['DNSBL'] / $stats[1]['Queries']) * 100, 100), 2);
				} else {
					$stats[$key][$type] = 0;
				}
			}

			elseif (is_numeric($pfb_table['stats'][$type])) {
				$stats[$key][$type] = number_format($pfb_table['stats'][$type], 0, '', ',' ) ?: 0;
			}

			else {
				$stats[$key][$type] = htmlspecialchars($pfb_table['stats'][$type]) ?: 0;
			}
		}
	}

	if (is_numeric($stats[1]['DNSBL'])) {
		$stats[1]['DNSBL'] = number_format($stats[1]['DNSBL'], 0, '', ',' ) ?: 0;
	}
	if (is_numeric($stats[1]['Queries'])) {
		$stats[1]['Queries'] = number_format($stats[1]['Queries'], 0, '', ',' ) ?: 0;
	}

	// The cells show an unknown DNSBL count with its reason as a tooltip; the titles built from $stats below take the plain word
	$shown = $stats;
	if (isset($dnsbl_unknown)) {
		$shown[1]['DNSBL'] = "<span title=\"{$dnsbl_unknown}\">{$stats[1]['DNSBL']}</span>";
	}

	if (isset($pfb_table['stats'])) {
		unset($pfb_table['stats']);
	}

	$counts = array('DNSBL' => '');	// no count without an answer of Core
	if (isset($pfb_table['counts'])) {
		foreach ($pfb_table['counts'] as $key => $line) {
			if (is_numeric($line)) {
				$counts[$key] = number_format($line, 0, '', ',' ) ?: 0;
			} else {
				$counts[$key] = htmlspecialchars($line) ?: 0;
			}
		}
		unset($pfb_table['counts']);
	}

	// Default the last-clear timestamps so they are defined when the stats below print
	// them even if the lookup finds no row (or the component is off). Behaviour-preserving.
	$ip_last_clear		= '';
	$dnsbl_last_clear	= '';

	// Collect Last packet clear timestamps
	if ($pfb['enable'] === PfbToggle::On) {
		// Core's own word before the first clear is 'Unknown'
		[$ip_last_clear, $dnsbl_last_clear] = array_map(static fn(mixed $time): string => in_array($time, array(NULL, '', 'Unknown'), TRUE) ? pfb_text('widget.unknown') : (string) $time,
			array($resolver_stats['lastClear']['ip'] ?? NULL, $resolver_stats['lastClear']['dnsbl'] ?? NULL));
	}

	// issue #3588: the pfB-DNS status row exists only while pfB-DNS is on
	$pfb_dns_cells = (($pfb['pfb_dns'] ?? NULL) === PfbToggle::On) ? pfb_dns_widget_status(pfb_dns_status()) : [];

	// Update values via AJAX
	if ($mode == 'js') {

		foreach ($pfb_dns_cells as $cell) {
			print("{$cell['anchor']}||{$cell['icon']}||{$cell['title']}\n");
		}

		foreach ($shown as $key => $group) {
			foreach ($group as $type => $value) {

				if ($type == 'Exempt') {
					print("DNSBLSTATUS||{$dnsbl_status}||{$dnsbl_msg}\n");
					print("{$type}||{$value}||-\n");
				} elseif ($type == 'Whitelist') {
					print("PFBSTATUS||{$pfb_status}||{$pfb_msg}\n");
					print("{$type}||{$value}||-\n");
				} else {
					print("{$type}||{$value}||-\n");
				}
			}
		}

		// Update titles: a script sets them as text
		$ip_cleared = pfb_text('widget.last_clear', array('time' => $ip_last_clear));
		$dnsbl_cleared = pfb_text('widget.last_clear', array('time' => $dnsbl_last_clear));
		print('Deny||' . implode('_BR_', array(pfb_text('widget.deny.title', array('count' => $stats[0]['Deny'])),
			pfb_text('widget.total', array('count' => $counts['Deny'])), $ip_cleared)) . "||title\n");
		print('Pass||' . implode('_BR_', array(pfb_text('widget.pass.title', array('count' => $stats[0]['Pass'])),
			pfb_text('widget.total', array('count' => $counts['Pass'])), $ip_cleared)) . "||title\n");
		print('Match||' . implode('_BR_', array(pfb_text('widget.match.title', array('count' => $stats[0]['Match'])),
			pfb_text('widget.total', array('count' => $counts['Match'])), $ip_cleared)) . "||title\n");

		print('DNSBL||' . implode('_BR_', array(pfb_text('widget.dnsbl.title', array('count' => isset($dnsbl_unknown) ? pfb_text('widget.unknown') : $stats[1]['DNSBL'])),
			pfb_text('widget.total', array('count' => $counts['DNSBL'])), $dnsbl_cleared)) . "||title\n");
		print('Queries||' . pfb_text('widget.queries.title') . "_BR_{$dnsbl_cleared}||title\n");
	}
	else {
		$tab4 = "\t\t\t\t";
		$tab5 = "\t\t\t\t\t";
		$tab6 = "\t\t\t\t\t\t";
		$tab7 = "\t\t\t\t\t\t\t";
		$tdl = "style=\"text-align: left;\"";

		// FA Icons
		$faicon = [
			['fa-solid fa-times text-danger', 'fa-solid fa-check text-success', 'fa-solid fa-filter', 'fa-solid fa-list-ol'],
			['fa-solid fa-times text-danger', 'fa-solid fa-history', 'fa-solid fa-percent', 'fa-solid fa-list-ol']
		];

		// Title descriptions
		$ip_cleared = pfb_text_html('widget.last_clear', array('time' => $ip_last_clear));
		$dnsbl_cleared = pfb_text_html('widget.last_clear', array('time' => $dnsbl_last_clear));
		$titles = array(
			array(	'Deny'		=> pfb_text_html('widget.deny.title', array('count' => $stats[0]['Deny']))
						. "\n" . pfb_text_html('widget.total', array('count' => $counts['Deny'])) . "\n{$ip_cleared}",
				'Pass'		=> pfb_text_html('widget.pass.title', array('count' => $stats[0]['Pass']))
						. "\n" . pfb_text_html('widget.total', array('count' => $counts['Pass'])) . "\n{$ip_cleared}",
				'Match'		=> pfb_text_html('widget.match.title', array('count' => $stats[0]['Match']))
						. "\n" . pfb_text_html('widget.total', array('count' => $counts['Match'])) . "\n{$ip_cleared}",
				'Exempt'	=> pfb_text_html('widget.exempt.title')),
			array(	'DNSBL'		=> pfb_text_html('widget.dnsbl.title', array(), array('count' => $stats[1]['DNSBL']))
						. "\n" . pfb_text_html('widget.total', array('count' => $counts['DNSBL'])) . "\n{$dnsbl_cleared}",
				'Queries'	=> pfb_text_html('widget.queries.title') . "\n{$dnsbl_cleared}",
				'Percent'	=> pfb_text_html('widget.percent.title'),
				'Whitelist'	=> pfb_text_html('widget.whitelist.title')));

		// pfB-DNS status row, above the IP and DNSBL rows (issue #3588)
		if ($pfb_dns_cells !== []) {
			print(pfb_dns_widget_row($pfb_dns_cells));
		}

		foreach ($shown as $key => $line) {
			$col = 0;

			// Print IP widget statistics
			if ($key == 0 && $col == 0) {
				print("<tr>\n{$tab5}<td {$tdl} title=\"" . htmlspecialchars($pfb_msg) . "\"><i class=\"PFBSTATUS {$pfb_status}\">"
					. "</i>&nbsp;&nbsp;<strong>IP</strong></td>\n");
			}

			// Print DNSBL widget statistics
			elseif ($key == 1 && $col == 0) {
				print("\n{$tab4}<tr>\n{$tab5}<td {$tdl} title=\"" . htmlspecialchars($dnsbl_msg) . "\"><i class=\"DNSBLSTATUS {$dnsbl_status}\">"
					. "</i>&nbsp;&nbsp;<strong>DNSBL</strong></td>\n");
			}

			// Print widget data
			foreach ($line as $data => $value) {

				if ($data == 'Exempt' || $data == 'Whitelist') {
					[$d_link, $d_title] = $data == 'Exempt' ? array('category.php?type=ipv4', pfb_text_html('widget.exempt.link'))
						: array('category.php?type=dnsbl', pfb_text_html('widget.whitelist.link'));
					print("{$tab5}<td {$tdl} title=\"{$titles[$key][$data]}\"><i class=\"{$faicon[$key][$col]}\"></i>&nbsp;&nbsp;"
						. "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"/pfblockerng/pfblockerng_{$d_link}\" title=\"{$d_title}\">"
						. "<small><span class=\"pfb_{$data}\">{$value}</span></small></a></td>\n");
				}
				else {
					print("{$tab5}<td {$tdl} class=\"pfb_title_{$data}\" title=\"{$titles[$key][$data]}\">"
						. "<i class=\"{$faicon[$key][$col]}\"></i>&nbsp;&nbsp;"
						. "<small><span class=\"pfb_{$data}\">{$value}</span></small></td>\n");
				}
				$col++;
			}

			// Print 'Click to Open Logs tab' icon
			if ($key == 0) {
				print("{$tab5}<td>\n{$tab6}<a target='_blank' rel='noopener noreferrer' href='pfblockerng/pfblockerng_log.php' "
					. "title='" . pfb_text_html('widget.open.logs') . "'>\n{$tab7}<i class='fa-regular fa-rectangle-list'></i>\n{$tab5}</a></td>\n"
					. "{$tab4}</tr>");
			}
			elseif ($key == 1) {
				print("{$tab4}</tr>\n");
			}
		}
	}

	// Use pfb_table array for next table function
	return $pfb_table;
}


// Update table contents
function pfBlockerNG_get_table($pfb_table, $mode='') {
	global $pfb;

	if (!empty($pfb_table)) {

		reset($pfb_table);
		$last_line = end($pfb_table);

		foreach ($pfb_table as $pfb_alias => $values) {

			if (is_numeric($values['count'])) {
				$values['count'] = number_format($values['count'], 0, '', ',' ) ?: 0;
			} elseif ($values['count'] === 'disabled') {	// Core's word for a group that is off
				$values['count'] = pfb_text('widget.count.disabled');
			}

			$alias_html = htmlspecialchars($pfb_alias);
			if ($pfb_alias === 'Upstream') {
				$alias_html = '<span class="pfb-widget-upstream" title="'
					. pfb_text_html('widget.upstream.title')
					. '">' . $alias_html . '</span>';
			}

			// pfBlockerNG_update_table() types every dnsbl-table row 'DNSBL'; IP rows never carry it.
			$group = (($values['type'] ?? '') === 'DNSBL') ? 'dnsbl' : 'ip';
			if ($group === 'dnsbl') {
				// Packet column pivot to Alerts Tab
				if ($values['packets'] > 0) {
					$packets  = "<a href=\"/pfblockerng/pfblockerng_alerts.php?filterdnsbl={$pfb_alias}\" ";
					$packets .= "target=\"_blank\" rel=\"noopener noreferrer\" title=\"" . pfb_text_html('widget.open.alerts') . "\" >{$values['packets']}</a>";
				} else {
					$packets = $values['packets'] ?: 0;
				}
			} else {
				// Add firewall rules count associated with alias
				$values['img'] = $values['img'] . '<span title="' . pfb_text_html('widget.rules.title') . '"></span>';
				if ($values['rule'] > 0) {
					$values['img'] .= "&nbsp;&nbsp;<small>({$values['rule']})</small>";
				}

				// A CrowdSec table (#4161) links to the CrowdSec Status subtab; it has no alias to pop up. The "no pfB_ tables"
				// error is not about it.
				$crowdsec = in_array($pfb_alias, PFB_CROWDSEC_TABLES, TRUE);

				// If packet fence errors found, display error.
				if ($pfb['pfctlerr'] && !$crowdsec) {
					$values['img'] = $pfb['err'];
				}

				// Packet column pivot to Alerts Tab
				if ($values['packets'] > 0) {
					$packets  = "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"/pfblockerng/pfblockerng_alerts.php?filterip={$pfb_alias}\" ";
					$packets .= "title=\"" . pfb_text_html('widget.open.alerts') . "\" >{$values['packets']}</a>";
				}
				else {
					$packets = $values['packets'] ?: 0;
				}

				if ($crowdsec) {
					$alias_html = '<a target="_blank" rel="noopener noreferrer" href="' . PFB_CROWDSEC_STATUS_PAGE
						. '" title="' . pfb_text_html('widget.open.crowdsec') . '">' . $alias_html . '</a>';
				}
				// Alias table popup
				elseif ($values['count'] > 0 && $pfb['popup'] == 'on') {
					$alias_html = "<a href=\"/firewall_aliases_edit.php?id={$values['id']}\" data-popover=\"true\" "
						. " data-trigger=\"hover focus\" title=\"" . pfb_text_html('widget.popup.title') . "\" data-content=\""
						. alias_info_popup($values['id']) . "\" data-html=\"true\">" . htmlspecialchars($pfb_alias) . "</a>";
				}
			}

			if ($mode == 'js') {
				print "{$alias_html}||{$values['count']}||{$packets}||{$values['update']}||{$values['img']}||{$group}\n";
			}
			else {
				print ("<tr data-pfb-group=\"{$group}\">
						<td><small>{$alias_html}</small></td>
						<td><small>" . htmlspecialchars((string) $values['count']) . "</small></td>
						<td><small>{$packets}</small></td>
						<td><small>" . htmlspecialchars($values['update']) . "</small></td>
						<td>{$values['img']}</td>
				</tr>");

				if ($values !== $last_line) {
					print ("\n\t\t\t\t");
				} else {
					print ("\r");
				}
			}
		}
	}
}

if (isset($_GET['pfb_widget_not_saved'])) {
	print_info_box(pfb_text_html('widget.error.not_written'), 'danger');
}
if (isset($_GET['pfb_widget_not_cleared'])) {
	print_info_box(pfb_text_html('widget.error.not_cleared'), 'danger');
}
?>

<style>
#pfb-tbl .pfb-widget-upstream { font-style: italic; opacity: 0.65; }
</style>
<form id="formicons" action="/widgets/widgets/pfblockerng.widget.php" method="post" class="form-horizontal">
<input type="hidden" name="pfblockerngack" id="pfblockerngack" value="">
<input type="hidden" name="pfblockerngclear" id="pfblockerngclear" value="">
<input type="hidden" name="pfblockerngclearall" id="pfblockerngclearall" value="">
<input type="hidden" name="pfblockerngclearip" id="pfblockerngclearip" value="">
<input type="hidden" name="pfblockerngcleardnsbl" id="pfblockerngcleardnsbl" value="">

	<!-- Print failed downloads (if any) -->
	<div class="table-responsive">
		<div id="pfBNG-failed">
			<!-- Print failed contents, subsequent refresh by javascript function -->
			<?=pfBlockerNG_get_failed()?>
		</div>

		<!-- Print Status header -->
		<table class="table table-condensed">
			<thead>
				<tr>
					<th width="17%"><!-- Status icon    --></th>
					<th width="17%"><!-- IP/DNSBL count --></th>
					<th width="17%"><!-- Permit count   --></th>
					<th width="17%"><!-- Match count    --></th>
					<th width="17%"><!-- Supp/White     --></th>
					<th width="15%"><!-- Icons	    --></th>
				</tr>
			</thead>
			<tbody id="pfBNG-header">
				<!-- Print header contents, subsequent refresh by javascript function -->
				<?php
				$pfb_table = pfBlockerNG_get_header();
				?>
			</tbody>
		</table>
	</div>

	<!-- Print main table header -->
	<div class="table-responsive" style="max-height: <?=$pfb['maxheight'];?>px; overflow: auto;">
		<table id="pfb-tbl" class="table table-striped table-hover table-condensed sortable-theme-bootstrap" data-sortable data-pfb-sortmix="<?=htmlspecialchars($pfb['sortmix'])?>">
			<thead>
				<tr>
					<th id="pfB_col1" ><?=pfb_text_html('widget.column.alias')?></th>
					<th id="pfB_col2" title="<?=pfb_text_html('widget.column.count.title')?>"><?=pfb_text_html('widget.column.count')?></th>
					<th id="pfB_col3" title="<?=pfb_text_html('widget.column.packets.title')?>"><?=pfb_text_html('widget.column.packets')?>
						<button type="button" class="fa-regular fa-trash-can no-confirm" style="background: none; border: 0; padding: 0;" id="pfblockerngclearicon" title="<?=pfb_text_html('widget.packets.clear')?>" aria-label="<?=pfb_text_html('widget.packets.clear')?>"></button>
					</th>
					<th id="pfB_col4" title="<?=pfb_text_html('widget.column.updated.title')?>"><?=pfb_text_html('widget.column.updated')?></th>
					<th><?=$pfb['down']?>&nbsp;<?=$pfb['up']?></th>
				</tr>
			</thead>
			<tbody id="pfBNG-table">
				<!-- Print table contents, subsequent refresh by javascript function -->
				<?=pfb_widget_table_call($pfb_table);?>
			</tbody>
		</table>
	</div>
</form>

<!-- Widget customization settings wrench -->
</div>
<?php
// issue #1497: pfSense dashboard widget-include convention provides $widgetname.
/** @var string $widgetname */
?>
<div id="widget-<?=$widgetname?>_panel-footer" class="panel-footer collapse">

<form action="/widgets/widgets/pfblockerng.widget.php" method="post" class="form-horizontal">
	<div class="form-group">
		<label for="pfb_popup" class="col-sm-8 control-label"><?=pfb_text_html('widget.popup.label')?></label>
		<div class="col-sm-2 checkbox">
			<label><input type="checkbox" name="pfb_popup" id="pfb_popup" value="on"
				<?=($pfb['popup'] == "on" ? 'checked' : '')?> /></label>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_show_agg" class="col-sm-8 control-label"><?=pfb_text_html('widget.aggregated.label')?></label>
		<div class="col-sm-2 checkbox">
			<label><input type="checkbox" name="pfb_show_agg" id="pfb_show_agg" value="on"
				<?=($pfb['show_agg'] == "on" ? 'checked' : '')?> /></label>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_clearip" class="col-sm-8 control-label"><?=pfb_text_html('widget.clear_ip.label')?></label>
		<div class="col-sm-4">
			<select name="pfb_clearip" id="pfb_clearip" class="form-control">
			<?php foreach (array('never' => pfb_text_html('widget.clear.never'), 'daily' => pfb_text_html('widget.clear.daily'), 'weekly' => pfb_text_html('widget.clear.weekly'))
				as $clearip => $cleartype):?>
				<option value="<?=$clearip?>" <?=($clearip == $pfb['clearip'] ? 'selected' : '')?> ><?=$cleartype?></option>
			<?php endforeach;?>
			</select>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_cleardnsbl" class="col-sm-8 control-label"><?=pfb_text_html('widget.clear_dnsbl.label')?></label>
		<div class="col-sm-4">
			<select name="pfb_cleardnsbl" id="pfb_cleardnsbl" class="form-control">
			<?php foreach (array('never' => pfb_text_html('widget.clear.never'), 'daily' => pfb_text_html('widget.clear.daily'), 'weekly' => pfb_text_html('widget.clear.weekly'))
				as $cleardnsbl => $cleartype):?>
				<option value="<?=$cleardnsbl?>" <?=($cleardnsbl == $pfb['cleardnsbl'] ? 'selected' : '')?> ><?=$cleartype?></option>
			<?php endforeach;?>
			</select>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_maxfails" class="col-sm-8 control-label"><?=pfb_text_html('widget.max_failed.label')?></label>
		<div class="col-sm-3">
			<input type="number" name="pfb_maxfails" id="pfb_maxfails" value="<?=$pfb['maxfails']?>"
				min="1" max="20" class="form-control" />
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_sortcolumn" class="col-sm-8 control-label"><?=pfb_text_html('widget.sort_column.label')?></label>
		<div class="col-sm-4">
			<select name="pfb_sortcolumn" id="pfb_sortcolumn" class="form-control">
			<?php foreach (array('none' => pfb_text_html('widget.sort_column.none'), 'alias' => pfb_text_html('widget.column.alias'),
			    'count' => pfb_text_html('widget.column.count'), 'packets' => pfb_text_html('widget.column.packets'), 'update' => pfb_text_html('widget.sort_column.update'))
				as $sort => $sorttype):?>
				<option value="<?=$sort?>" <?=($sort == $pfb['sortcolumn'] ? 'selected' : '')?> ><?=$sorttype?></option>
			<?php endforeach;?>
			</select>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_sortmix" class="col-sm-8 control-label"><?=pfb_text_html('widget.sort_combined.label')?></label>
		<div class="col-sm-2 checkbox">
			<label><input type="checkbox" name="pfb_sortmix" id="pfb_sortmix" value="on"
				<?=($pfb['sortmix'] == "on" ? 'checked' : '')?> /></label>
		</div>
	</div>
	<div class="form-group">
		<label id="pfb_sortdir_label" class="col-sm-8 control-label"><?=pfb_text_html('widget.sort_direction.label')?></label>
		<div class="col-sm-4" role="radiogroup" aria-labelledby="pfb_sortdir_label">
			<label><input type="radio" name="pfb_sortdir" id="pfb_sortdir_asc" value="asc"
				<?=($pfb['sortdir'] == "asc" ? 'checked' : '')?> /> <?=pfb_text_html('widget.sort_direction.ascending')?></label>
			<label><input type="radio" name="pfb_sortdir" id="pfb_sortdir_des" value="des"
				<?=($pfb['sortdir'] == "des" ? 'checked' : '')?> /> <?=pfb_text_html('widget.sort_direction.descending')?></label>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_maxheight" class="col-sm-8 control-label"><?=pfb_text_html('widget.max_height.label')?></label>
		<div class="col-sm-3">
			<input type="number" name="pfb_maxheight" id="pfb_maxheight" value="<?=$pfb['maxheight'];?>"
				min="100" max="2500" step="10" class="form-control" />
		</div>
	</div>
	<div class="form-group">
		<div class="col-sm-offset-4 col-sm-8">
			<button type="submit" name="pfb_submit" id="pfb_submit" class="btn btn-primary">
				<i class="fa-solid fa-save icon-embed-btn"></i><?=pfb_text_html('widget.save')?>
			</button>
		</div>
	</div>
</form>

<script>
var pfBlockerNG_ackText = <?=pfb_js_string(pfb_text('widget.failed.clear.confirm'))?>;
var pfBlockerNG_clearTexts = <?=json_encode(array(
	'title'		=> pfb_text('widget.clear_dialog.title'),
	'help'		=> '<div><p>' . pfb_text_html('widget.clear_dialog.help') . '</p><p><span class="text-danger">' . pfb_text_html('common.warning') . '</span> '
		. pfb_text_html('widget.clear_dialog.help.ip') . '</p></div>',
	'all'		=> pfb_text('widget.clear_dialog.all'),
	'cancel'	=> pfb_text('common.cancel')), JSON_HEX_TAG | JSON_HEX_AMP)?>;
</script>
