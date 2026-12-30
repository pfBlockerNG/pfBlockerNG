<?php
/*
 * pfblockerng_category.php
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

$action = $gtype = '';
$post_type_valid = FALSE;
$rowdata = array();
$rowid = 0;

if (isset($_GET)) {
	if (isset($_GET['savemsg']) && !empty($_GET['savemsg'])) {
		$savemsg = htmlspecialchars($_GET['savemsg']);
		$savemsg_class = isset($_GET['refused']) ? 'danger' : 'success';	// issue #6408: a delete that was refused is no success
	}
	if (isset($_GET['rowid']) && !empty($_GET['rowid'])) {
		$temp_value = pfb_filter($_GET['rowid'], PFB_FILTER_NUM, 'Category');
                if (!empty($temp_value)) {
			$rowid = $temp_value ?: 0;
		}
	}
	if (isset($_GET['type']) && !empty($_GET['type'])) {
		$temp_value = pfb_filter($_GET['type'], PFB_FILTER_HTML, 'Category');
		if (in_array($temp_value, array('ipv4', 'ipv6', 'geoip', 'dnsbl'))) {
			$gtype = $temp_value;
		}
	}
}

if (isset($_POST)) {
	if (isset($_POST['savemsg']) && !empty($_POST['savemsg'])) {
		$savemsg = htmlspecialchars($_POST['savemsg']);
	}
	if (isset($_POST['rowid']) && !empty($_POST['rowid'])) {
		$temp_value = pfb_filter($_POST['rowid'], PFB_FILTER_NUM, 'Category');
		if (!empty($temp_value)) {
			$rowid = $temp_value ?: 0;
		}
	}
	$post_type_valid = isset($_POST['type']) && is_string($_POST['type']) && in_array($_POST['type'], array('ipv4', 'ipv6', 'geoip', 'dnsbl'), TRUE);
	if ($post_type_valid) {
		$gtype = $_POST['type'];
	}

	// AJAX request
	if (isset($_POST['postdata']) && !empty($_POST['postdata'])) {
		parse_str($_POST['postdata'], $post_data);
	}
	if (isset($_POST['ids']) && !empty($_POST['ids'])) {
		parse_str($_POST['ids'], $post_ids);
	}
	if (isset($_POST['act']) && !empty($_POST['act'])) {
		if ($_POST['act'] == 'del') {
			$action = 'del';
		} elseif ($_POST['act'] == 'update') {
			$action = 'update';
		}
	}
}

if (!empty($action) && !$post_type_valid) {
	print(json_encode(array(pfb_text_html('groups.error.type'))));
	exit;
}

// Default so $conf_type is defined on every path. The GeoIP case below doesn't set it;
// it is only ever used under the `$type != 'GeoIP'` guard, where the switch always sets it.
$conf_type = '';

switch ($gtype) {
	case 'ipv4':
		$type		= 'IPv4';	// in the descriptions of configuration writes
		$conf_type	= PFB_GROUPS_SECTIONS['ipv4'];
		break;
	case 'ipv6':
		$type		= 'IPv6';
		$conf_type	= PFB_GROUPS_SECTIONS['ipv6'];
		break;
	case 'geoip':
		$type		= 'GeoIP';
		break;
	case 'dnsbl':
	default:
		$gtype		= 'dnsbl';
		$type		= 'DNSBL Groups';
		$conf_type	= PFB_GROUPS_SECTIONS['dnsbl'];
		break;
}

$type_name = $gtype === 'dnsbl' ? pfb_text('tab.dnsbl_groups') : pfb_list_type_name($gtype);

$pfb_groups_changed = FALSE;

// Collect rowdata
if ($type != 'GeoIP') {
	$rowdata_path = "installedpackages/{$conf_type}/config";
	$rowdata = config_get_path($rowdata_path, []);
} else {

	// Collect GeoIP rowdata
	foreach ($pfb['continents'] as $continent => $pfb_alias) {
		$continent_config = config_get_path('installedpackages/pfblockerng' . strtolower(str_replace(' ', '', $continent)) . '/config', [[
			'action' => 'Disabled',
			'cron' => 'Never',
			'aliaslog' => 'enabled'
		]]);

		if (!is_array($continent_config[0])) {
			$continent_config[0] = array();
		}
		$continent_config[0]['aliasname']		= $continent;
		$continent_config[0]['filename']		= str_replace(' ', '_', $continent);
		$continent_config[0]['description']		= pfb_text('groups.geoip.description', array('name' => $continent));
		$rowdata = array_merge($rowdata, $continent_config);
	}
}

// Remove any empty '<config></config>' XML tags
if (isset($rowdata[0]) && empty($rowdata[0]) && isset($rowdata_path)) {
	unset($rowdata[0]);
	$rowdata = array_values($rowdata);
	config_set_path($rowdata_path, $rowdata);
	$pfb_written = write_config("pfBlockerNG: Removed empty rowdata", FALSE);
	$pfb_groups_changed = !pfb_dns_config_write_failed($pfb_written);
}
if ($action === '' && $pfb_groups_changed) {
	pfb_core_settings_changed(NULL, TRUE);
}

if (!empty($action) && isset($gtype) && isset($rowid)) {

	switch ($action) {
		case 'del':
			$pfb_deleted = FALSE;
			$name = pfb_filter($rowdata[$rowid]['aliasname'] ?? '', PFB_FILTER_WORD, 'Category');
			if (empty($name) || !isset($rowdata[$rowid])) {
				$savemsg = pfb_text('groups.delete.not_found', array('type' => $type_name, 'name' => $name));
			} elseif (pfb_filter($_POST['aliasname'] ?? '', PFB_FILTER_WORD, 'Category') !== $name) {
				// issue #3945: the row index alone can be another group by now (the one the page showed was deleted since)
				$savemsg = pfb_text('groups.delete.changed');
			} elseif ($gtype == 'dnsbl' && ($pfb_in_policy = pfb_policy_dnsbl_group_refusal($name)) !== NULL) {	// issue #1621
				$savemsg = $pfb_in_policy;
			} else {
				// issue #4111: another stored group can have the name, which its policies and open failures then stay with
				$pfb_name_stays = in_array($name, array_column(array_diff_key($rowdata, [$rowid => TRUE]), 'aliasname'), TRUE);
				if ($gtype == 'dnsbl' && !$pfb_name_stays) {
					pfb_policy_dnsbl_group_removed($name);
				}
				if (isset($rowdata_path)) {
					unset($rowdata[$rowid]);
					config_set_path($rowdata_path, array_values($rowdata));
				}
				$pfb_written = write_config("pfBlockerNG: Removed [ {$type} | {$name} ]", FALSE);
				if (pfb_dns_config_write_failed($pfb_written)) {
					$savemsg = pfb_text('groups.delete.not_written');
				} else {
					$pfb_groups_changed = TRUE;
					pfb_mark_pending_changes();	// applies on the next Update, not on save
					// issue #1014/#1019/#2060: close the removed alias's alias-pass ledger entries, once the removal is written.
					if (!$pfb_name_stays) {
						pfb_sync_status_close_removed_alias($gtype, $name, $pfb['outpostdir']);
					}
					$savemsg = pfb_text('groups.delete.done', array('type' => $type_name, 'name' => $name));
					$pfb_deleted = TRUE;
				}
			}
			if ($pfb_groups_changed) {
				pfb_core_settings_changed(NULL, TRUE);
			}
			header("Location: /pfblockerng/pfblockerng_category.php?type={$gtype}&savemsg=" . urlencode($savemsg) . ($pfb_deleted ? '' : '&refused=1'));
			exit;

		case 'update':
			// issue #1496: reads at 251/286/300 hit undefined on normal AJAX
			// act=update/reorder flows with no init (the old idiom was a no-op).
			// No isset($input_errors) consumer downstream -- safe unconditional init.
			$input_errors = array();
			// issue #3288: a VALIDATED bulk Save runs the upgrade facade BEFORE
			// persisting choices. $rowdata (read at :123) is now stale for any row
			// the facade just converted -- refresh before postdata/ids[] below.
			if ($gtype == 'dnsbl' && pfb_dnsbl_policy_upgrade()) {
				$rowdata = config_get_path("installedpackages/{$conf_type}/config", []);
			}
			if (is_array($rowdata)) {
				// issue #3945: every posted row names its group; the rowids are indexes into $rowdata as this request read it
				$input_errors = pfb_category_update_identity_errors($post_data ?? array(), $post_ids ?? array(), $rowdata);

				$aliaslog_values = array('enabled',
							'disabled',
							'disabled_log',
							'nxdomain_log',	// issue #31: NXDOMAIN logging
							'nxdomain',	// issue #31: NXDOMAIN no logging
							'nodata_log',	// issue #3243: NODATA logging
							'nodata'	// issue #3243: NODATA no logging
							);

				// issue #3288: the DNSBL-only 'logging' field additionally accepts the
				// live-inheritance 'default' token; 'aliaslog' (ipv4/ipv6) does not.
				$logging_values = array_merge($aliaslog_values, array('default'));


				// Parse POST and save new values
				if (!empty($post_data) && is_array($post_data)) {
					foreach ($post_data as $key => $value) {
						if (strpos($key, '-') !== FALSE) {
							$k_field = explode('-', $key);

							if (count($k_field) != 2) {
								$input_errors[] = pfb_text_html('groups.error.fields', array('field' => $key));
							}

							// Validate Variable names
							$valid_vars = ($gtype === 'dnsbl') ? array('action', 'logging') : array('action', 'aliaslog');
							$valid_vars[] = 'aliasname';	// issue #3945: names the group shown at the row; judged by pfb_category_update_identity_errors()
							if (in_array($k_field[0], $valid_vars)) {
								$variable = $k_field[0];
							} else {
								$input_errors[] = pfb_text_html('groups.error.variable', array('field' => $k_field[0]));
								// issue #1496: mirrors the sibling continue below (!is_string($value))
								// -- without it, switch ($variable) runs with $variable undefined on
								// an invalid prefix, producing a warning plus a second garbled error.
								continue;
							}

							// Validate Rowid
							$temp_value = pfb_filter($k_field[1], PFB_FILTER_NUM, 'Category');
							if (!empty($temp_value) || $k_field[1] == 0) {
								$rowid = $temp_value ?: 0;
							} else {
								$input_errors[] = pfb_text_html('groups.error.row', array('row' => $k_field[1]));
							}
							if (!isset($rowdata[$rowid])) {
								$input_errors[] = pfb_text_html('groups.error.row_gone', array('row' => $k_field[1]));
								continue;
							}
							if (!is_string($value)) {
								$input_errors[] = pfb_text_html('groups.error.value');
								continue;
							}

							switch ($variable) {
								case 'action':
									if (!pfb_group_action_valid($value, $gtype)) {
										$input_errors[] = pfb_text_html('groups.error.action', array('value' => $value));
									} elseif ($gtype === 'dnsbl' && $value !== 'unbound' && ($rowdata[$rowid]['action'] ?? '') === 'unbound'
									    && ($pfb_in_policy = pfb_policy_dnsbl_group_refusal((string) ($rowdata[$rowid]['aliasname'] ?? ''))) !== NULL) {	// issue #1621
										$input_errors[] = htmlspecialchars($pfb_in_policy, ENT_NOQUOTES);
									} elseif ($gtype !== 'dnsbl') {	// issue #6448: a change to such a permit gets the check of the editors; a stored one stays
										$pfb_stored = $gtype === 'geoip'
										    ? (array) config_get_path('installedpackages/pfblockerng' . strtolower(str_replace(' ', '', $rowdata[$rowid]['aliasname'])) . '/config/0', [])
										    : $rowdata[$rowid];
										if ($value !== ($pfb_stored['action'] ?? '')) {
											foreach (pfb_permit_inbound_errors($value, $pfb_stored) as $pfb_open) {
												$input_errors[] = htmlspecialchars($pfb_open, ENT_NOQUOTES);
											}
										}
									}
									break;
								case 'aliaslog':
									if ($gtype === 'dnsbl' || !in_array($value, $aliaslog_values)) {
										$input_errors[] = pfb_text_html('groups.error.aliaslog', array('value' => $value));
									}
									break;
								case 'logging':
									if ($gtype !== 'dnsbl' || !in_array($value, $logging_values)) {
										$input_errors[] = pfb_text_html('groups.error.logging', array('value' => $value));
									}
									break;
								case 'aliasname':
									break;
								default:
									$input_errors[] = pfb_text_html('groups.error.variable_name', array('field' => $variable));
							}

							if (!$input_errors && $variable !== 'aliasname') {
								if ($gtype != 'geoip') {
									$rowdata[$rowid][$variable] = pfb_filter($value, PFB_FILTER_HTML, 'Category');
									if (isset($rowdata_path)) {
										config_set_path("{$rowdata_path}/{$rowid}/{$variable}", $rowdata[$rowid][$variable]);
									}
								} else {
									$continent = pfb_filter(strtolower(str_replace(' ', '', $rowdata[$rowid]['aliasname'])), PFB_FILTER_HTML, 'Category');

									config_set_path("installedpackages/pfblockerng{$continent}/config/0/{$variable}", pfb_filter($value, PFB_FILTER_HTML, 'Category'));
								}
							}
						}
					}
				}

				// Save new Table order format (via AJAX)
				if (!empty($post_ids['ids']) && is_array($post_ids['ids'])) {
					$new_rows = array();
					$pfb_ordered_rows = array();
					foreach ($post_ids['ids'] as $key => $value) {

						$temp_value = pfb_filter($key, PFB_FILTER_NUM, 'Category');
						if (!empty($temp_value) || $key == 0) {
							$key = $temp_value ?: 0;
						} else {
							$input_errors[] = pfb_text_html('groups.error.order', array('position' => $key));
						}

						$pfb_ids_row = pfb_category_ids_row($value);	// issue #3955: the parse the identity check reads rows with
						if ($pfb_ids_row === NULL) {
							$input_errors[] = is_string($value) ? pfb_text_html('groups.error.order_row', array('row' => $value)) : pfb_text_html('groups.error.order_type');
							continue;
						}
						$rowid = $pfb_ids_row;

						if (!isset($rowdata[$rowid])) {
							$input_errors[] = pfb_text_html('groups.error.order_gone', array('row' => $value));
						}
						if (!$input_errors) {
							$new_rows[$key] = $rowdata[$rowid];
							$pfb_ordered_rows[$rowid] = TRUE;
						}
					}

					if (!$input_errors) {
						// Core may have appended groups since this form read the order: keep the unposted rows.
						foreach ($rowdata as $pfb_row_key => $pfb_row) {
							if (!isset($pfb_ordered_rows[$pfb_row_key])) {
								$new_rows[] = $pfb_row;
							}
						}
						$rowdata = $new_rows;
						if (isset($rowdata_path)) {
							config_set_path($rowdata_path, $rowdata);
						}
					}
				}

				// issue #6162: an Exempt group takes no typed network that is too wide
				if (!$input_errors && in_array('Exempt', $post_data ?? [], TRUE)) {
					$input_errors = array_map(htmlspecialchars(...), pfb_feeds_faults($gtype, pfb_shared_feeds_stored("feeds/{$gtype}", 0), $rowdata));
				}

				// Save postdata and Table re-ordering
				if (!$input_errors) {
					$pfb_written = write_config("pfBlockerNG: Saved page order format/settings for [ {$type} ]", FALSE);
					if (pfb_dns_config_write_failed($pfb_written)) {
						$input_errors[] = pfb_text_html('groups.error.not_written');
					} else {
						$pfb_groups_changed = TRUE;
						pfb_mark_pending_changes();	// applies on the next Update, not on save
					}
				}
				if ($input_errors) {
					print(json_encode($input_errors));
				}
			}
			if ($pfb_groups_changed) {
				pfb_core_settings_changed(NULL, TRUE);
			}
	}
	exit;
}

$pg_url = '/pfblockerng/pfblockerng_ip.php';

if ($gtype == 'dnsbl') {
	$pg_url = '/pfblockerng/pfblockerng_dns_general.php';
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', $gtype === 'dnsbl' ? pfb_text('tab.dns') : pfb_text('tab.ip'), $type_name);
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', "{$pg_url}", '@self');
$shortcut_section = 'pfblockerng';

include_once('head.inc');

if ($gtype === 'dnsbl') {
	pfb_display_dns_tabs('groups');
} else {
	pfb_display_ip_tabs($gtype);
}
pfb_print_pending_changes_box();

if (isset($savemsg)) {
	print_info_box($savemsg, $savemsg_class ?? 'success');
}

?>
<form action="pfblockerng_category.php" method="post" name="iform" id="iform">
<div id="savemsg_json" class="alert" role="alert"></div>
<input id="type" name="type" type="hidden" value="<?=$gtype?>"/>
<input type="hidden" name="rowid" id="rowid" value="">
<input type="hidden" name="aliasname" id="aliasname" value="">
<input type="hidden" name="act" id="act" value="">

<div class="panel panel-default">
	<div class="panel-heading">
		<?php if ($gtype != 'geoip'):
			$pageid = 'pfb_table'; ?>

			<h2 class="panel-title"><?=pfb_text_html('groups.summary', array('type' => $type_name))?><?php if (!config_path_enabled('system/webgui', 'roworderdragging')): ?> &emsp;&emsp;<?=pfb_text_html('groups.summary.drag')?><?php endif; ?></h2>
		<?php else:
			$pageid = 'pfb_table_geoip'; ?>

			<h2 class="panel-title"><?=pfb_text_html('groups.summary', array('type' => $type_name))?></h2>
		<?php endif; ?>
	</div>
	<div id="<?=$pageid;?>" class="panel-body">

		<?php
			// issue #1497: read at 565, reachable only when $gtype == 'geoip' (same
			// guard as below) -- but that guard is far enough away, across a table
			// render loop, that PHPStan can't correlate the two.
			$country_verify = FALSE;
			if ($gtype == 'geoip') {
				$mmsg = pfb_country_credential_notice();
				$country_verify = $mmsg === '';
				if ($mmsg !== '') {
					print_callout('<p><strong>' . htmlspecialchars($mmsg) . '</strong><br />'
						. '<a href="/pfblockerng/pfblockerng_ip.php">' . pfb_text_html('geoip.ip_tab') . '</a></p>', 'warning', '');
				}
			}
		?>

		<div class="table-responsive">
		<table id="<?=$pageid;?>" class="table table-striped table-hover table-compact sortable-theme-bootstrap table-rowdblclickedit" data-sortable>
			<thead>
				<tr id="pfb_header">
					<th><?=pfb_text_html('groups.name.label')?></th>
					<th><?=pfb_text_html('groups.description.label')?></th>
					<th><?=pfb_text_html('group.action.label')?></th>
					<?php if ($gtype == 'dnsbl'): ?>
						<th><?=pfb_text_html('dnsbl.logging.label')?></th>
					<?php else: ?>
						<th><?=pfb_text_html('groups.logging.label')?></th>
					<?php endif; ?>
					<th><!----- Buttons -----></th>
					<?php if ($gtype != 'geoip'): ?>
					<th><!----- Reorder -----></th>
					<?php endif; ?>
				</tr>
			</thead>
			<tbody>

				<?php
				// issue #1497: read at 594 ($r_id +1, the "Add" link). Both branches
				// below provably assign it (foreach over a proven non-empty $rowdata,
				// or the else's explicit -1); this default changes nothing at runtime.
				$r_id = -1;
				$unused_groups = $gtype === 'dnsbl' ? pfb_policy_unused_dnsbl_groups() : [];
				if (!empty($rowdata) && !empty($rowdata[0])):
					foreach ($rowdata as $r_id => $row): ?>

				<tr style="vertical-align: top"<?php if ($gtype != 'geoip'): ?> class="sortable"<?php endif; ?> id="pfb_r<?=$r_id;?>">
					<td>
					<?php
						$aliasname_raw = $row['aliasname'] ?? '';
						$row['aliasname'] = htmlspecialchars($aliasname_raw);
						if (mb_strlen($aliasname_raw, 'UTF-8') >= 20) {
							print ("<p title=\"{$row['aliasname']}\">" . htmlspecialchars(mb_substr($aliasname_raw, 0, 15, 'UTF-8')) . '...</p>');
						} else {
							print ($row['aliasname']);
						}
					?>
					<input type="hidden" name="aliasname-<?=$r_id?>" value="<?=htmlspecialchars($aliasname_raw, ENT_QUOTES)?>"/>
					</td>

					<td>
					<?php
						$description_raw = $row['description'] ?? '';
						$row['description'] = htmlspecialchars($description_raw);
						if (mb_strlen($description_raw, 'UTF-8') >= 20) {
							print ("<p title=\"{$row['description']}\">" . htmlspecialchars(mb_substr($description_raw, 0, 15, 'UTF-8')) . '...</p>');
						} else {
							print ($row['description']);
						}
					?>
					</td>

					<td>
					<?php
						if ($gtype == 'ipv4' || $gtype == 'ipv6' || $gtype == 'geoip') {
							$list_array = pfb_rule_action_choices();
						} else {
							$list_array = array('Disabled' => pfb_text('common.disabled'), 'unbound' => pfb_text('common.enable'));
						}
						if ($gtype == 'ipv4' || $gtype == 'ipv6') {
							$list_array['Exempt'] = pfb_text('rules.action.exempt');
						}
						if (!pfb_group_action_valid($rowdata[$r_id]['action'] ?? NULL, $gtype)) {
							$rowdata[$r_id]['action'] = 'Disabled';
						}

						$selectadd = new Form_Select(
								'action-' . $r_id,
								pfb_text('rules.action.label'),
								$rowdata[$r_id]['action'],
								$list_array
						);
						$selectadd->setWidth(8)->setAttribute('style', 'width: auto');
						print ($selectadd);
						if (in_array($aliasname_raw, $unused_groups, TRUE)) {
							print ('<div class="text-danger" style="clear: both">' . pfb_text_html('dnsbl.group.not_in_use', array(), array(
								'baseline' => '<a href="' . PFB_GROUP_POLICIES_PAGE . '?act=baseline">' . pfb_text_html('policy.baseline.name') . '</a>'
							)) . '</div>');
						}
					?>
					</td>

					<td>
					<?php
						if ($gtype == 'ipv4' || $gtype == 'ipv6' || $gtype == 'geoip') {
							$field = 'aliaslog-' . $r_id;
							$logtype = $rowdata[$r_id]['aliaslog'] ?? 'enabled';
						} else {
							$field = 'logging-' . $r_id;
							// issue #3288: ALWAYS the row's own normalized choice -- never
							// substituted with the active global mechanism, or an unchanged
							// bulk Save would silently erase every group's saved choice.
							$logtype = pfb_dnsbl_group_logging($rowdata[$r_id]['logging'] ?? NULL, $pfb['dnsbl_policy_legacy']);
						}

						$log_error = '';
						if ($gtype == 'dnsbl') {
							$log_options = ['default' => pfb_text('common.default_choice')] + pfb_dnsbl_mechanism_labels();

							// issue #3288: annotate the EFFECTIVE mechanism's label only --
							// the SELECTED (and therefore submitted) $logtype above is never
							// touched, so an unchanged bulk Save can never erase a saved choice.
							if ($pfb['dnsbl_global_mode'] === PfbDnsblGlobalMode::Override) {
								$active_mechanism = $pfb['dnsbl_global_log'];
								$log_options[$active_mechanism] = pfb_text('groups.logging.override', ['mode' => $log_options[$active_mechanism]]);
							} else {
								$log_options['default'] = pfb_text('groups.logging.default', ['mode' => $log_options[$pfb['dnsbl_global_log']]]);
							}
						}
						else {
							$log_options = [ 'enabled' => pfb_text('common.enabled'), 'disabled' => pfb_text('common.disabled') ];
						}

						$selectadd = new Form_Select(
								$field,
								pfb_text('dnsbl.logging.label'),
								$logtype,
								$log_options
						);
						$selectadd->setWidth(8)->setAttribute('style', 'width: auto')
							  ->setHelp($log_error);
						print ($selectadd);
					?>
					</td>

					<td>
					<?php if ($gtype != 'geoip'): ?>
						<a href="/pfblockerng/pfblockerng_category_edit.php?type=<?=$gtype?>&rowid=<?=$r_id?>">
							<i class="fa-solid fa-pencil" alt="edit"></i>
						</a>
						<i class="fa-solid fa-trash-can icon-pointer no-confirm"
							title="<?=pfb_text_html('groups.delete.title', array('name' => $aliasname_raw))?>"
							onclick="$('#rowid').val('<?=$r_id?>');$('#aliasname').val(<?=htmlspecialchars(json_encode($aliasname_raw, JSON_INVALID_UTF8_SUBSTITUTE), ENT_QUOTES)?>);$('#act').val('del');pfb_rownamedelete();">
						</i>

						<?php
							if ($gtype == 'dnsbl' && isset($row['order']) && $row['order'] == 'primary'):
						?>
							<i class="fa-regular fa-square-check" style="cursor: default" title="<?=pfb_text_html('groups.primary.title')?>"></i>
							<?php endif; ?>

					<?php elseif ($country_verify && file_exists("/usr/local/www/pfblockerng/pfblockerng_{$row['filename']}.php")): ?>
						<a href="/pfblockerng/pfblockerng_<?=$row['filename'];?>.php">
							<i class="fa-solid fa-pencil" alt="edit"></i>
						</a>
					<?php endif; ?>

					</td>
				</tr>
					<?php endforeach; ?>
				<?php else: $r_id = -1; ?>

				<tr>
					<td>
						<?php if ($gtype == 'dnsbl'): ?>
						<?=pfb_text_html('groups.none.dnsbl')?>
						<br /><?=pfb_text_html('groups.none.dnsbl.add')?>
						<br /><br /><?=pfb_text_html('groups.none.dnsbl.feeds')?>
						<?php else: ?>
						<?=pfb_text_html('groups.none.ip')?>
						<br /><?=pfb_text_html('groups.none.ip.add')?>
						<br /><br /><?=pfb_text_html('groups.none.ip.feeds')?>
						<?php endif; ?>
					</td>
				</tr>
				<?php endif; ?>
			</tbody>
		</table>
		</div>
	</div>
	<nav class="action-buttons">
		<?php if ($gtype != 'geoip'): ?>
		<a href="/pfblockerng/pfblockerng_category_edit.php?type=<?=$gtype?>&rowid=<?=$r_id +1?>" class="btn btn-sm btn-success">
			<i class="fa-solid fa-plus icon-embed-btn"></i>
			<?=pfb_text_html('common.add')?>
		</a>
		<?php endif; ?>
		<button class="btn btn-sm btn-primary" type="button" id="btnsave" title="<?=pfb_text_html('groups.save.title')?>">
			<i class="fa-solid fa-save icon-embed-btn"></i>
			<?=pfb_text_html('common.save')?>
		</button>&emsp;
	</nav>
</div>

<?php
if ($gtype == 'geoip') {
	print_callout(pfb_country_credit() . '
			<p>' . pfb_text_html('groups.geoip.help.schedule') . '
			' . pfb_text_html('geoip.notes.source', array(), array('link' => '<a href="/pfblockerng/pfblockerng_ip.php">' . pfb_text_html('geoip.ip_tab') . '</a>')) . '</p>
			<p>' . pfb_text_html('groups.geoip.help.wan') . '
			' . pfb_text_html('geoip.notes.permit') . '</p>
			<p>' . pfb_text_html('groups.geoip.help.entry') . '</p>
			<p>' . pfb_text_html('common.changes_applied') . '</p>');
}
elseif ($gtype == 'dnsbl') {
	print_callout('<p>' . pfb_text_html('common.changes_applied') . '</p>
			<p>' . pfb_text_html('groups.dnsbl.help.order') . '</p>');
}
else {
	print_callout('<p>' . pfb_text_html('common.changes_applied') . '</p>');
}
?>
</form>

<script type="text/javascript">
//<![CDATA[

var pagetype = null;
// ADR-63: mirrors system/webgui/roworderdragging -- OFF (default) keeps drag
// enabled alongside anchor-click; ON restricts reordering to anchor-click only.
var pfb_drag_enabled = <?=config_path_enabled('system/webgui', 'roworderdragging') ? 'false' : 'true';?>;

function pfb_rownamedelete() {
	if (confirm(<?=pfb_js_string(pfb_text('groups.delete.confirm'))?>)) {
		$('form').submit();
	}
}

events.push(function() {

	function save_new_changes() {
		var gtype = "<?=$gtype?>";
		if ($('#pfb_table table tbody').length == 0) {
			var ids = '';
		} else {
			var ids = pfb_reorder_read_order('#pfb_table table tbody', 'tr.sortable');
		}
		var postdata = $('#iform').serialize();

		if (confirm(<?=pfb_js_string(pfb_text('groups.save.confirm'))?>)) {

			ajaxRequest = $.ajax(
				{
					type: 'post',
					url: '/pfblockerng/pfblockerng_category.php',
					data: {
						rowid: '0',
						act: 'update',
						type: gtype,
						ids: ids,
						postdata: postdata
					}
				}
			);

			// issue #6464: the server can have saved before its answer was lost, so the page does not say that it failed
			var unknown = function () {
				$('#savemsg_json').show().addClass('alert-danger').text(<?=pfb_js_string(pfb_text('groups.save.unknown'))?>);
				document.getElementById('topmenu').scrollIntoView(true);
			};
			ajaxRequest.fail(unknown);

			// Deal with the results of the above ajax call
			ajaxRequest.done(function (response, textStatus, jqXHR) {
				if (response == '') {
					$('form').submit();
				} else {
					var json;
					try {
						json = jQuery.parseJSON(response);
					} catch (e) {	// the login page of a session that ended, or a PHP error
						unknown();
						return;
					}
					$('#savemsg_json').show();
					$('#savemsg_json').addClass("alert-danger")
					output = <?=pfb_js_string(pfb_text_html('groups.save.failed') . '<br />')?>;
					$.each(json, function(key, value) {
						output += value + "<br />"  
					});
					$('#savemsg_json').html(output);
					var scrollToEl = document.getElementById('topmenu');
					scrollToEl.scrollIntoView(true);
				}
			});
		}
	}

	// Move line (User mouse drag) + anchor-click (issue #1147); drag stays
	// gated by pfb_drag_enabled (system/webgui/roworderdragging).
	pfb_reorder_init('#pfb_table table tbody', 'tr.sortable', null, pfb_drag_enabled, <?=json_encode(pfb_reorder_texts(), JSON_HEX_TAG | JSON_HEX_AMP)?>);

	$('#savemsg_json').hide();
	$('#btnsave').click(function() {
		save_new_changes();
		$('#savemsg_json').hide();
	});
});

//]]>
</script>
<?=pfb_category_js_asset_render()?>
<?php include('foot.inc');?>
