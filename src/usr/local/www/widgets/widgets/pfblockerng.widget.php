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
$pfb_widget_include = '/usr/local/www/widgets/include/widget-pfblockerng.inc';
if (!file_exists($pfb_widget_include)) {
	$pfb_widget_include = dirname(__DIR__) . '/include/widget-pfblockerng.inc';
}
@require_once($pfb_widget_include);
$pfb_widget_pkg_include = '/usr/local/pkg/pfblockerng/pfblockerng.inc';
if (!file_exists($pfb_widget_pkg_include)) {
	$pfb_widget_pkg_include = dirname(__DIR__, 3) . '/pkg/pfblockerng/pfblockerng.inc';
}
@require_once($pfb_widget_pkg_include);
@require_once('guiconfig.inc');

pfb_global();

// Image source definition
$pfb['down']	= '<i class="fa-solid fa-turn-down" title="No Rules are Defined using this Alias"></i>';
$pfb['up']	= '<i class="fa-solid fa-turn-up text-success" title="Rules are Defined using this Alias (# of fw rules defined)"></i>';
$pfb['err']	= '<i class="fa-solid fa-minus-circle text-danger" title="No pfB_ tables were found in the firewall."></i>';

// Widget customizations
$wglobal_array = array ('popup' => 'off', 'sortcolumn' => 'none', 'sortmix' => 'off', 'sortdir' => 'asc',
			'maxfails' => 3, 'maxheight' => 2500, 'clearip' => 'never', 'cleardnsbl' => 'never', 'show_agg' => 'off');

$pfb['wglobal'] = PfbConfig::readSection('installedpackages/pfblockerngglobal');
foreach ($wglobal_array as $type => $value) {
	$pfb[$type] = $pfb['wglobal']['widget-' . "{$type}"] ?: $value;
}

if ($_GET) {

	// Called by Ajax to update failed download contents
	if ($_GET['getNewFailed']) {
		pfBlockerNG_get_failed();
		return;
	}

	// Called by Ajax to update widget contents
	elseif ($_GET['getNewWidget']) {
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
		if (is_numeric($_POST['pfb_maxfails'] ?? '') && $_POST['pfb_maxfails'] < 100) {
			$pfb['wglobal']['widget-maxfails']	= $_POST['pfb_maxfails'];
			// foreign key: pfblockerngglobal/widget-* are dashboard widget keys, not in registry
			config_set_path('installedpackages/pfblockerngglobal/widget-maxfails', $pfb['wglobal']['widget-maxfails']);
		}
		if (is_numeric($_POST['pfb_maxheight'] ?? '') && $_POST['pfb_maxheight'] < 10000) {
			$pfb['wglobal']['widget-maxheight']	= $_POST['pfb_maxheight'];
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

		write_config('pfBlockerNG: Saved Widget customizations via Dashboard');
		pfb_core_settings_changed(NULL, TRUE);	// Core decides the counter lane from these cadences; outside any lock, and a failure never undoes the save
		header("Location: /");
		exit(0);
	}

	// Clear widget Failed downloads
	// issue #1050: $nocsrf=TRUE means csrf-magic never runs here -- gate the mutation itself.
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngack')) {
		exec("{$pfb['sed']} -i '' 's/FAIL/Fail/g' /var/log/pfblockerng/error.log");
		// issue #999: ADR-61 moved the reporting list to the sync-status ledger --
		// close the entries it actually reads, not just the retired error.log.
		pfBlockerNG_clearfailed($pfb['dbdir']);
		// issue #4257: and the Core Updater's retry counts, so the next Update fetches a cleared feed instead of skipping it
		$failure = pfb_reset_feed_failures('pfb_core_call');
		if ($failure !== NULL) {
			pfb_logger("\n Clear Failed Downloads: the Core Updater's retry counts were not reset: {$failure}\n", 1);
		}
		header("Location: /");
		exit(0);
	}

	// Clear widget IP/DNSBL Packet Counts
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngclearall')) {
		pfBlockerNG_clearip();
		pfBlockerNG_clearsqlite('clearip');
		pfBlockerNG_clearsqlite('cleardnsbl');
		header("Location: /");
		exit(0);
	}

	// Clear widget IP Packet Counts
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngclearip')) {
		pfBlockerNG_clearip();
		pfBlockerNG_clearsqlite('clearip');
		header("Location: /");
		exit(0);
	}

	// Clear widget DNSBL Packet Counts
	elseif (pfb_widget_post_guard($_POST, $_SERVER, 'pfblockerngcleardnsbl')) {
		pfBlockerNG_clearsqlite('cleardnsbl');
		header("Location: /");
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

	// DNSBL collect statistics
	if (pfb_dnsbl_active()) {

		$pfb['dnsbl_missing'] = TRUE;	// Flag to indicate error message to user in widget
		$db_handle = pfb_open_sqlite(1, 'Widget stats');
		if ($db_handle) {
			$result = $db_handle->query("SELECT * FROM dnsbl;");
			if ($result) {
				while ($res = $result->fetchArray(SQLITE3_ASSOC)) {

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
		pfb_close_sqlite($db_handle);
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


// Close every open PHP-owned sync-status ledger entry (both facilities) -- the
// "Clear Failed Downloads" icon's manual dismiss. issue #999: never touches the
// python-owned ledger (the gateway's exclusive writer).
function pfBlockerNG_clearfailed($ledger_dir) {
	foreach (pfb_sync_status_list_open($ledger_dir) as $entry) {
		pfb_sync_status_close($entry['facility'], $entry['item'], $entry['stage'], $ledger_dir);
	}
}


// Called on initial load and Ajax to update Failed download contents (Create href to Alias/Group editor)
function pfBlockerNG_get_failed() {
	global $pfb;
	$response = '';

	// ADR-61: ledger-driven -- merge PHP (both facilities) + Python-owned entries,
	// most-recently-touched first (the old grep's array_reverse equivalent).
	$entries = array_merge(pfb_sync_status_list_open($pfb['dbdir']), pfb_py_sync_status_list_open(pfb_dns_core_status()['dnsbl']['ledger'] ?? NULL));
	usort($entries, fn ($a, $b) => $b['last_seen'] <=> $a['last_seen']);

	if (!empty($entries)) {

		$list_type = array( 'pfblockernglistsv4' => 'ipv4', 'pfblockernglistsv6' => 'ipv6', 'pfblockerngdnsbl' => 'dnsbl' );
		// a Core feed kind: its groups' config section and the suffix Core's feed names carry
		$core_kinds = ['ipv4' => ['pfblockernglistsv4', '_v4'], 'ipv6' => ['pfblockernglistsv6', '_v6'], 'dnsbl' => ['pfblockerngdnsbl', '']];
		$emheight = ($pfb['maxfails'] * 1.37) + 0.1;
		$response .= "\r";
		$response .= "<ol style=\"white-space: nowrap; text-overflow: ellipsis; max-height: {$emheight}em; overflow-y: scroll;\"><small>";

		$tab6 = "\t\t\t\t\t";
		$tab7 = "\t\t\t\t\t\t";
		$counter = 1;
		// issue #1497: read at the link build below only when $pfb_found is TRUE,
		// which is set in the same loop iteration that assigns both -- provably
		// paired, but PHPStan can't correlate that across the nested foreach/break 2.
		$key = '';
		$type = '';

		foreach ($entries as $entry) {
			$text = htmlspecialchars($entry['message']);

			// A recognized item is the structured, code-controlled field a link is
			// built from -- never the free-text message (that coupling is exactly
			// the log-format fragility this ADR retires).
			if (str_starts_with($entry['item'], 'pfB_')) {
				$pfb_prefix = 'pfB_';
			} elseif (str_starts_with($entry['item'], 'DNSBL_')) {
				$pfb_prefix = 'DNSBL_';
			} else {
				$pfb_prefix = '';
			}

			$pfb_found = FALSE;
			$f_alias   = '';
			if ($pfb_prefix !== '') {
				$f_alias = substr($entry['item'], strlen($pfb_prefix));
				// Remove trailing IP type
				$suffix = substr($f_alias, -3);
				if ($suffix == '_v4' || $suffix == '_v6') {
					$f_alias = substr($f_alias, 0, -3);
				}

				if (!empty(pfb_filter($f_alias, PFB_FILTER_WORD, 'widget'))) {
					foreach ($list_type as $conf_type => $type) {
						// foreign structure: pfblockernglistsv4/v6/dnsbl list sections are not in registry
						foreach (config_get_path("installedpackages/{$conf_type}/config", []) as $key => $alias) {
							if ($alias['aliasname'] == $f_alias) {
								$pfb_found = TRUE;
								break 2;
							}
						}
					}
				}
			}

			if ($pfb_found) {
				$link   = "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"/pfblockerng/pfblockerng_category_edit.php?type={$type}&act=edit&rowid={$key}\" ";
				$link  .= "\"title=\"Click to view Alias\" >{$pfb_prefix}{$f_alias}</a>";
				// Prepend, never splice into $text: the message is free-text and is not
				// guaranteed to contain "{$pfb_prefix}{$f_alias}" verbatim -- a guaranteed
				// link beats a fragile substring match against writer-authored wording.
				$final = "{$link}: {$text}";
			}
			elseif ($pfb_prefix === '' && preg_match('#^(?:(?:feed|ip-set|ip-aggregate|dnsbl)/|(?:geoip|core-updater|pending-marker)$)#D', $entry['item'])) {
				// issue #4471: Core's issues (pfb_outpost_issues()) name a feed or set by resource id. Link the group that
				// holds it; anything no group answers is named by the item itself.
				$c_kind = $c_group = $c_feed = NULL;
				$c_label = '';
				if (preg_match('#^ip-set/(\w+)/(ipv4|ipv6)$#D', $entry['item'], $m)) {
					[$c_kind, $c_group, $c_label] = [$m[2], $m[1], "pfB_{$m[1]}"];
				} elseif (preg_match('#^feed/custom:(ipv4|ipv6|dnsbl):(\w+)$#D', $entry['item'], $m)) {
					[$c_kind, $c_group, $c_label] = [$m[1], $m[2], $m[2] . '_custom' . $core_kinds[$m[1]][1]];
				} elseif (preg_match('#^feed/(ipv4|ipv6|dnsbl):(\w+)$#D', $entry['item'], $m)) {
					[$c_kind, $c_feed, $c_label] = [$m[1], $m[2], $m[2]];
				}
				$c_href = NULL;
				if ($c_kind !== NULL) {
					[$c_section, $c_suffix] = $core_kinds[$c_kind];
					// foreign structure: pfblockernglistsv4/v6/dnsbl list sections are not in registry
					foreach (config_get_path("installedpackages/{$c_section}/config", []) as $c_key => $c_alias) {
						if (!is_array($c_alias)) {
							continue;
						}
						$c_rows = is_array($c_alias['row'] ?? NULL) ? $c_alias['row'] : [];
						$c_name = is_string($c_alias['aliasname'] ?? NULL) ? $c_alias['aliasname'] : NULL;
						// a group owns its rows' feeds and, only when its custom list is non-empty, the feed Core names after that
						// list, "<group>_custom<suffix>" (dnsblset.go dnsblFeeds, ipsets.go); without one the name is a header
						$c_custom = is_string($c_alias['custom'] ?? NULL) && (string) base64_decode($c_alias['custom']) !== '';
						$c_holds = $c_group !== NULL
						    ? $c_name === $c_group
						    : ($c_custom && $c_name !== NULL && "{$c_name}_custom{$c_suffix}" === $c_feed)
						    || in_array($c_feed, array_map(fn ($row) => is_array($row) ? ($row['header'] ?? '') . $c_suffix : '', $c_rows), TRUE);
						if ($c_holds) {
							$c_href = '/pfblockerng/pfblockerng_category_edit.php?' . http_build_query(['type' => $c_kind, 'act' => 'edit', 'rowid' => $c_key]);
							break;
						}
					}
				}
				$final = $c_href === NULL ? htmlspecialchars($entry['item']) . ": {$text}"
				    : '<a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($c_href) . '" title="Click to view Alias">'
				    . htmlspecialchars($c_label) . "</a>: {$text}";
			}
			else {
				$final = $text;
			}

			if ($counter == 1) {
				$response .= "{$tab6}<li>{$final}&emsp;\n{$tab7}<i class=\"fa-regular fa-trash-can icon-pointer\" id=\"pfblockerngackicon\"
						title=\"" . gettext("Clear Failed Downloads") . "\" ></i></li>\n";
			} else {
				$response .= "{$tab6}<li>{$final}</li>\n";
			}
			$counter++;
		}
		$response .= "</small>
				</ol>";
	} else {
		// Print MaxMind version when failed downloads is null
		$maxver = htmlspecialchars( exec("grep -o 'Last-.*' /var/log/pfblockerng/maxmind_ver"));
		$response .= "&emsp;<small>MaxMind: {$maxver}</small>";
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
		$pfb_msg	= 'pfBlockerNG is Active.';

		// ADR-61: yellow on ANY open facility='ip' sync-status entry (dedup is
		// just one stage among several now, not a separately-coded branch).
		$pfb_ip_open = pfb_sync_status_list_open($pfb['dbdir'], 'ip');
		if (!empty($pfb_ip_open)) {
			$pfb_status	= 'fa-solid fa-exclamation-circle text-warning';
			// Match on stage, not item: an admin-named alias literally called "dedup"
			// would otherwise be misclassified as the dedup-sanity sentinel entry.
			$pfb_ip_other	= array_filter($pfb_ip_open, fn ($entry) => $entry['stage'] !== 'dedup');
			$pfb_msg	= empty($pfb_ip_other)
				? 'pfBlockerNG deDuplication is out of sync. Use \'Run Now\' on \'Update\' with \'Force\' set to \'Parse\' to correct.'
				: sprintf('pfBlockerNG has %d open issue(s). See the Failed Downloads list below.', count($pfb_ip_open));
		}
	} else {
		$pfb_status = 'fa-solid fa-times-circle text-danger';
		$pfb_msg = 'pfBlockerNG is Disabled.';
	}

	$unbound_validate = pfb_unbound_py_host_running();

	// Status indicator if DNSBL is actively running
	if ($pfb['enable'] === PfbToggle::On && $pfb['pfb_dns'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On && $pfb['unbound_state'] === PfbToggle::On && $unbound_validate) {

		// ADR-61: yellow on ANY open facility='dnsbl' entry, merged PHP + Python ledgers.
		$pfb_dnsbl_open = array_merge(pfb_sync_status_list_open($pfb['dbdir'], 'dnsbl'), pfb_py_sync_status_list_open(pfb_dns_core_status()['dnsbl']['ledger'] ?? NULL));
		if (!empty($pfb_dnsbl_open)) {
			$dnsbl_status	= 'fa-solid fa-exclamation-circle text-warning';
			$dnsbl_msg	= sprintf('DNSBL has %d open issue(s). See the Failed Downloads list below.', count($pfb_dnsbl_open));
		} else {
			$dnsbl_status	= 'fa-solid fa-check-circle text-success';
			$dnsbl_msg	= 'DNSBL is Active.';
		}
	} else {
		$dnsbl_status		= 'fa-solid fa-times-circle text-danger';

		// ADR-61: disabled-with-errors wording, from the ledger (never py_error.log).
		$pfb_dnsbl_open = array_merge(pfb_sync_status_list_open($pfb['dbdir'], 'dnsbl'), pfb_py_sync_status_list_open(pfb_dns_core_status()['dnsbl']['ledger'] ?? NULL));
		$dnsbl_msg = empty($pfb_dnsbl_open)
			? 'DNSBL is Disabled.'
			: 'DNSBL is Disabled with errors! See the Failed Downloads list below.';
	}

	// Collect folder/file counts
	$stats = array();
	// ADR-53 review finding B: '?? ""' -- absent from config.xml until the
	// IP-settings page's first post-upgrade save. Precomputed (complex '{$...}'
	// string interpolation does not support the '??' operator).
	$v4supp_val  = $pfb['ipconfig']['v4suppression'] ?? '';
	$widget_head = 	array ( array (	'Deny'		=> '',
					'Pass'		=> '',
					'Match'		=> '',
					'Suppression'	=> "{$v4supp_val}"),

				array (	'DNSBL'		=> '',
					'Queries'	=> '',
					'Percent'	=> '',
					'Whitelist'	=> "{$pfb['dnsblconfig']['whitelist']}"));

	foreach ($widget_head as $key => $line) {
		foreach ($line as $type => $config_path) {

			$stats[$key][$type] = 0;
			if ($type == 'DNSBL') {
				if (isset($pfb['dnsbl_missing'])) {
					$stats[$key][$type] = "<span title=\"*** SQLite database 'pfb_py_dnsbl.sqlite' is missing; use 'Run Now' on 'Update' with 'Run Scope' set to 'DNSBL' and 'Force' set to 'Parse' to recover! ***\">Unknown</span>";
				} else {
					$stats[$key][$type] = htmlspecialchars($pfb_table['stats']['DNSBL'] ?? '');
				}
			}

			elseif ($type == 'Suppression' || $type == 'Whitelist') {

				$gcount = 0;
				foreach (pfb_text_area_decode($config_path, TRUE, FALSE, TRUE) as $cline) {
					if (!str_starts_with(trim($cline), '#') && !empty($cline)) {
						$gcount++;
					}
				}

				// ADR-53: the Suppression count was v4-only ($config_path above
				// is v4suppression) -- fold in v6suppression too, now that the
				// Alerts "+" writes v6 entries as well, so the widget stat reflects
				// the TOTAL suppressed-host count across both families.
				if ($type == 'Suppression') {
					// ADR-53 review finding B: '?? ""' -- same absent-key guard
					// as the v4 read above.
					foreach (pfb_text_area_decode($pfb['ipconfig']['v6suppression'] ?? '', TRUE, FALSE, TRUE) as $cline) {
						if (!str_starts_with(trim($cline), '#') && !empty($cline)) {
							$gcount++;
						}
					}
				}

				if (is_numeric($gcount)) {
					$stats[$key][$type] = number_format( $gcount, 0, '', ',' ) ?: 0;
				} else {
					$stats[$key][$type] = htmlspecialchars($gcount) ?: 0;
				}
			}

			elseif ($type == 'Queries') {
				$resolver	= array();
				$pfb_found	= FALSE;

				$db_handle = pfb_open_sqlite(3, 'Resolver collect queries');
				if ($db_handle) {

					$result = $db_handle->query("SELECT * FROM resolver WHERE row = 0;");
					if ($result) {
						while ($qstats = $result->fetchArray(SQLITE3_ASSOC)) {
							$pfb_found	= TRUE;
							$resolver[]	= $qstats;
						}
					}

					// Create new row
					if (!$pfb_found) {
						$db_update = "INSERT INTO resolver ( row, totalqueries, queries ) VALUES ( 0, 0, 0 );";
						$db_handle->exec("BEGIN TRANSACTION;"
								. "{$db_update}"
								. "END TRANSACTION;");
					}
				}
				pfb_close_sqlite($db_handle);

				// issue #1777: a fresh box has no $db_handle (SQLite DB not yet
				// created) -- $resolver stays empty and every $resolver[0][...]
				// read below hits an undefined array key. Seed the same shape the
				// SELECT above produces (row 0, both counters absent/zero).
				// No off-appliance test: reaching here needs a real SQLite handle
				// plus the enclosing stats walk, so the named regression detector
				// is the live functional-UI sweep (tests/smoke/ui) alone -- the
				// baseline entry this fix retires is only REPORTED as stale by
				// conftest.py's pytest_sessionfinish (tests/smoke/ui/conftest.py
				// ~:501-506): a green sweep never proves a fix by itself, only a
				// burn-down PR that deletes the entry and re-runs RED does.
				if (!isset($resolver[0])) {
					$resolver[0] = array('totalqueries' => 0, 'queries' => 0);
				}

				if (!is_numeric($resolver[0]['totalqueries'])) {
					$resolver[0]['totalqueries'] = 0;
				}
				if (!is_numeric($resolver[0]['queries'])) {
					$resolver[0]['queries'] = 0;
				}
				$stats[$key][$type] = ($resolver[0]['totalqueries'] ?: 0) + ($resolver[0]['queries'] ?: 0);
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

	if (isset($pfb_table['stats'])) {
		unset($pfb_table['stats']);
	}

	$counts = array();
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
		$db_handle = pfb_open_sqlite(6, 'Last Clear Stats');
		$pfb_found = FALSE;
		if ($db_handle) {
			$result = $db_handle->query("SELECT * FROM lastclear WHERE row = 0;");
			if ($result) {
				while ($res = $result->fetchArray(SQLITE3_ASSOC)) {
					if ($res['lastipclear'] !== NULL) {
						$ip_last_clear		= htmlspecialchars("{$res['lastipclear']}");
						$dnsbl_last_clear	= htmlspecialchars("{$res['lastdnsblclear']}");
						$pfb_found = TRUE;
					}
				}
			}

			if (!$pfb_found) {
				$db_update = "INSERT into lastclear (row, lastipclear, lastdnsblclear) VALUES (0, 'Unknown', 'Unknown');";
				$db_handle->exec("BEGIN TRANSACTION;"
						. "{$db_update}"
						. "END TRANSACTION;");
			}
		}
	}

	// issue #3588: the pfB-DNS status row exists only while pfB-DNS is on
	$pfb_dns_cells = (($pfb['pfb_dns'] ?? NULL) === PfbToggle::On) ? pfb_dns_widget_status(pfb_dns_status()) : [];

	// Update values via AJAX
	if ($mode == 'js') {

		foreach ($pfb_dns_cells as $cell) {
			print("{$cell['anchor']}||{$cell['icon']}||{$cell['title']}\n");
		}

		foreach ($stats as $key => $group) {
			foreach ($group as $type => $value) {

				if ($type == 'Suppression') {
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

		// Update titles
		print("Deny||Number of BLOCK & REJECT packet(s) blocked: {$stats[0]['Deny']}_BR_Total Count: {$counts['Deny']}"
			. "_BR_Last clear: {$ip_last_clear}||title\n");
		print("Pass||Number of PERMIT packet(s) passed: {$stats[0]['Pass']}_BR_Total Count: {$counts['Pass']}"
			. "_BR_Last clear: {$ip_last_clear}||title\n");
		print("Match||Number of MATCH packet(s) matched: {$stats[0]['Match']}_BR_Total Count: {$counts['Match']}"
			. "_BR_Last clear: {$ip_last_clear}||title\n");

		// Don't add DNSBL title if entry is "Unknown"
		if (!isset($pfb['dnsbl_missing'])) {
			print("DNSBL||DNSBL blocks: {$stats[1]['DNSBL']}_BR_Total Count: {$counts['DNSBL']}"
				. "_BR_Last clear: {$dnsbl_last_clear}||title\n");
			print("Queries||Number of Unbound Resolver Queries since last clearing_BR_Last clear: {$dnsbl_last_clear}\n");
		}
		else {
			print("DNSBL||{$counts['DNSBL']}\n");
		}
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
		$titles = array ( array (	'Deny'		=> "Number of BLOCK & REJECT packet(s) blocked: {$stats[0]['Deny']}"
									. "\nTotal Count: {$counts['Deny']}"
									. "\nLast clear: {$ip_last_clear}",
						'Pass'		=> "Number of PERMIT packet(s) passed: {$stats[0]['Pass']}"
									. "\nTotal Count: {$counts['Pass']}"
									. "\nLast clear: {$ip_last_clear}",
						'Match'		=> "Number of MATCH packet(s) matched: {$stats[0]['Match']}"
									. "\nTotal Count: {$counts['Match']}"
									. "\nLast clear: {$ip_last_clear}",
						'Suppression'	=> 'Number of IP entries in the Suppression List'),

				 array (	'DNSBL'		=> "DNSBL blocks: {$stats[1]['DNSBL']}"
									. "\nTotal Count: {$counts['DNSBL']}"
									. "\nLast clear: {$dnsbl_last_clear}",
						'Queries'	=> 'Number of Unbound Resolver Queries since last clearing'
									. "\nLast clear: {$dnsbl_last_clear}",
						'Percent'	=> 'Percentage of Domains Blocked vs Unbound Resolver Queries',
						'Whitelist'	=> 'Number of Domain entries in the DNSBL Whitelist'));

		// pfB-DNS status row, above the IP and DNSBL rows (issue #3588)
		if ($pfb_dns_cells !== []) {
			print(pfb_dns_widget_row($pfb_dns_cells));
		}

		foreach ($stats as $key => $line) {
			$col = 0;

			// Print IP widget statistics
			if ($key == 0 && $col == 0) {
				print("<tr>\n{$tab5}<td {$tdl} title=\"{$pfb_msg}\"><i class=\"PFBSTATUS {$pfb_status}\">"
					. "</i>&nbsp;&nbsp;<strong>IP</strong></td>\n");
			}

			// Print DNSBL widget statistics
			elseif ($key == 1 && $col == 0) {
				print("\n{$tab4}<tr>\n{$tab5}<td {$tdl} title=\"{$dnsbl_msg}\"><i class=\"DNSBLSTATUS {$dnsbl_status}\">"
					. "</i>&nbsp;&nbsp;<strong>DNSBL</strong></td>\n");
			}

			// Print widget data
			foreach ($line as $data => $value) {

				if ($data == 'Suppression' || $data == 'Whitelist') {
					$d_type = ($data == 'Suppression') ? 'ip' : 'dnsbl';
					$d_anchor = pfb_widget_anchor_layout_render($d_type)[$data === 'Suppression' ? 'suppression' : 'whitelist'];
					print("{$tab5}<td {$tdl} title=\"{$titles[$key][$data]}\"><i class=\"{$faicon[$key][$col]}\"></i>&nbsp;&nbsp;"
						. "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"/pfblockerng/pfblockerng_{$d_type}.php#{$d_anchor}\" title=\"Link to {$data}\">"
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
					. "title='" . gettext('Open "Logs"') . "'>\n{$tab7}<i class='fa-regular fa-rectangle-list'></i>\n{$tab5}</a></td>\n"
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
			}

			$alias_html = htmlspecialchars($pfb_alias);
			if ($pfb_alias === 'Upstream') {
				$alias_html = '<span class="pfb-widget-upstream" title="'
					. htmlspecialchars(
						'Domains blocked by your upstream DNS resolver rather than by a pfBlockerNG feed. Only counts when the Resolver is forwarding.',
						ENT_QUOTES,
						'UTF-8'
					)
					. '">' . $alias_html . '</span>';
			}

			// pfBlockerNG_update_table() types every dnsbl-table row 'DNSBL'; IP rows never carry it.
			$group = (($values['type'] ?? '') === 'DNSBL') ? 'dnsbl' : 'ip';
			if ($group === 'dnsbl') {
				// Packet column pivot to Alerts Tab
				if ($values['packets'] > 0) {
					$packets  = "<a href=\"/pfblockerng/pfblockerng_alerts.php?filterdnsbl={$pfb_alias}\" ";
					$packets .= "target=\"_blank\" rel=\"noopener noreferrer\" title=\"Open &quot;Reports&quot; &gt; &quot;Alerts&quot;\" >{$values['packets']}</a>";
				} else {
					$packets = $values['packets'] ?: 0;
				}
			} else {
				// Add firewall rules count associated with alias
				$values['img'] = $values['img'] . '<span title="Alias Firewall Rule count"></span>';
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
					$packets .= "title=\"Open &quot;Reports&quot; &gt; &quot;Alerts&quot;\" >{$values['packets']}</a>";
				}
				else {
					$packets = $values['packets'] ?: 0;
				}

				if ($crowdsec) {
					$alias_html = '<a target="_blank" rel="noopener noreferrer" href="' . PFB_CROWDSEC_STATUS_PAGE
						. '" title="Open &quot;CrowdSec&quot; &gt; &quot;Status&quot;">' . $alias_html . '</a>';
				}
				// Alias table popup
				elseif ($values['count'] > 0 && $pfb['popup'] == 'on') {
					$alias_html = "<a href=\"/firewall_aliases_edit.php?id={$values['id']}\" data-popover=\"true\" "
						. " data-trigger=\"hover focus\" title=\"pfBlockerNG Alias details\" data-content=\""
						. alias_info_popup($values['id']) . "\" data-html=\"true\">" . htmlspecialchars($pfb_alias) . "</a>";
				}
			}

			if ($mode == 'js') {
				print "{$alias_html}||{$values['count']}||{$packets}||{$values['update']}||{$values['img']}||{$group}\n";
			}
			else {
				print ("<tr data-pfb-group=\"{$group}\">
						<td><small>{$alias_html}</small></td>
						<td><small>{$values['count']}</small></td>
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
					<th id="pfB_col1" ><?=gettext("Alias");?></th>
					<th id="pfB_col2" title="The count can be a mixture of Single IPs or CIDR values"><?=gettext("Count");?></th>
					<th id="pfB_col3" title="Total Packet counts by IP Alias / DNSBL Group"><?=gettext("Packets");?>
						<i class='fa-regular fa-trash-can icon-pointer' id='pfblockerngclearicon' title="Clear Packets"></i>
					</th>
					<th id="pfB_col4" title="Last Update (Date/Time) of the Alias"><?=gettext("Updated");?></th>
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
		<label class="col-sm-8 control-label">Enable Alias Table Popup</label>
		<div class="col-sm-2 checkbox">
			<label><input type="checkbox" name="pfb_popup" value="on"
				<?=($pfb['popup'] == "on" ? 'checked' : '')?> /></label>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_show_agg" class="col-sm-8 control-label"><?=gettext('Show Aggregated Aliases')?></label>
		<div class="col-sm-2 checkbox">
			<label><input type="checkbox" name="pfb_show_agg" value="on"
				<?=($pfb['show_agg'] == "on" ? 'checked' : '')?> /></label>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_clearip" class="col-sm-8 control-label">Enter frequency to clear the IP counters</label>
		<div class="col-sm-4">
			<select name="pfb_clearip" class="form-control">
			<?php foreach (array('never' => gettext('Never'), 'daily' => gettext('Daily'), 'weekly' => gettext('Weekly'))
				as $clearip => $cleartype):?>
				<option value="<?=$clearip?>" <?=($clearip == $pfb['clearip'] ? 'selected' : '')?> ><?=$cleartype?></option>
			<?php endforeach;?>
			</select>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_cleardnsbl" class="col-sm-8 control-label">Enter frequency to clear the DNSBL/Unbound counters</label>
		<div class="col-sm-4">
			<select name="pfb_cleardnsbl" class="form-control">
			<?php foreach (array('never' => gettext('Never'), 'daily' => gettext('Daily'), 'weekly' => gettext('Weekly'))
				as $cleardnsbl => $cleartype):?>
				<option value="<?=$cleardnsbl?>" <?=($cleardnsbl == $pfb['cleardnsbl'] ? 'selected' : '')?> ><?=$cleartype?></option>
			<?php endforeach;?>
			</select>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_maxfails" class="col-sm-8 control-label">Enter number of download fails to display (default:3)</label>
		<div class="col-sm-3">
			<input type="number" name="pfb_maxfails" value="<?=$pfb['maxfails']?>"
				min="1" max="20" class="form-control" />
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_sortcolumn" class="col-sm-8 control-label">Enter Sort Column</label>
		<div class="col-sm-4">
			<select name="pfb_sortcolumn" class="form-control">
			<?php foreach (array('none' => gettext('None'), 'alias' => gettext('Alias'), 'count' => gettext('Count'),
			    'packets' => gettext('Packets'), 'update' => gettext('Update'))
				as $sort => $sorttype):?>
				<option value="<?=$sort?>" <?=($sort == $pfb['sortcolumn'] ? 'selected' : '')?> ><?=$sorttype?></option>
			<?php endforeach;?>
			</select>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_sortmix" class="col-sm-8 control-label"><?=gettext('Combined sort (IP/DNSBL)')?></label>
		<div class="col-sm-2 checkbox">
			<label><input type="checkbox" name="pfb_sortmix" value="on"
				<?=($pfb['sortmix'] == "on" ? 'checked' : '')?> /></label>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_sortdir" class="col-sm-8 control-label"><?=gettext('Select sort direction')?></label>
		<div class="col-sm-4">
			<label><input type="radio" name="pfb_sortdir" id="pfb_sortdir_asc" value="asc"
				<?=($pfb['sortdir'] == "asc" ? 'checked' : '')?> /> <?=gettext('Ascending')?></label>
			<label><input type="radio" name="pfb_sortdir" id="pfb_sortdir_des" value="des"
				<?=($pfb['sortdir'] == "des" ? 'checked' : '')?> /> <?=gettext('Descending')?></label>
		</div>
	</div>
	<div class="form-group">
		<label for="pfb_maxheight" class="col-sm-8 control-label"><?=gettext('Widget max height in px (default:2500)')?></label>
		<div class="col-sm-3">
			<input type="number" name="pfb_maxheight" value="<?=$pfb['maxheight'];?>"
				min="100" max="2500" step="10" class="form-control" />
		</div>
	</div>
	<div class="form-group">
		<div class="col-sm-offset-4 col-sm-8">
			<button type="submit" name="pfb_submit" id="pfb_submit" class="btn btn-primary">
				<i class="fa-solid fa-save icon-embed-btn"></i><?=gettext('Save Settings')?>
			</button>
		</div>
	</div>
</form>
