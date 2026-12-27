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

/*
 * Discover available Blacklist providers by globbing '*_global_usage' files in
 * the package directory. Each file is a plain-text feed definition (KEY: value)
 * describing one squidguard-style provider: metadata (XML/TITLE/DESCR/FEED/SIZE/
 * WEBSITE/LICENSE) plus the list of categories it offers (NAME: lines, with
 * per-language NAME/DESC variants). Dropping in a new '*_global_usage' file adds
 * a provider to this page with no code changes; it is parsed below into
 * $blacklist_types / $blacklist_options. Feeds are fetched from FEED and
 * extracted into Core's /var/db/pfblockerng/core/<XML>/.
 */
$blacklist_types = glob("/usr/local/pkg/pfblockerng/*_global_usage");

// Temporarily Discontinue Shallalist
if (isset($blacklist_types) && is_array($blacklist_types)) {
	foreach ($blacklist_types as $b_key => $b_type) {
		if ($b_type == '/usr/local/pkg/pfblockerng/shallalist_global_usage') {
			unset($blacklist_types[$b_key]);
		}
	}
}

$blacklist_options = array();
if (!empty($blacklist_types)) {
	foreach ($blacklist_types as $key => $type) {

		$validate		= 0;
		$list			= array();
		$list['CONTENTS']	= file($type, FILE_SKIP_EMPTY_LINES|FILE_IGNORE_NEW_LINES);
		$list['CATEGORIES']	= array();

		if (is_array($list['CONTENTS'])) {
			foreach ($list['CONTENTS'] as $line => $data) {

				$data = trim($data);
				if (str_starts_with($data, '#') || empty($data)) {
					unset($list['CONTENTS'][$line]);
					continue;
				}

				foreach (array('TITLE', 'DESCR', 'XML', 'FEED', 'SIZE', 'WEBSITE', 'LICENSE', 'REG') as $setting) {
					if (isset($list[$setting])) {
						continue;
					}

					// Collect Categories for Save validation
					if (strpos($data, 'NAME:') !== FALSE) {
						$list['CATEGORIES'][] = trim(strstr($data, '	', FALSE));
					}

					if (strpos($data, "{$setting}:") !== FALSE) {

						$match = array_map('trim', explode(':', $data, 2));
						if ($setting == 'XML') {
							// Sanitize config variable name
							$list[$setting] = strtolower(preg_replace("/\W/", '', $match[1]));
						}
						elseif ($setting == 'DESCR') {
							$list[$setting] = html_entity_decode($match[1]);
						}
						else {
							$list[$setting] = $match[1];
						}

						unset($list['CONTENTS'][$line]);
						if (!empty($list[$setting]) && $setting != 'REG') {
							$validate++;
						}
						break;
					}
				}
			}
		}

		// Only add Blacklist if settings are validated
		if ($validate == 7) {
			$blacklist_types[$list['XML']]	= $list;
			$blacklist_options		= array_merge($blacklist_options, array($list['XML'] => $list['DESCR']));
		}
		unset($blacklist_types[$key]);
	}
}

$pfb['bconfig']	= PfbConfig::readSection('installedpackages/pfblockerngblacklist');

$pconfig = array();
$pconfig['blacklist_enable']		= $pfb['bconfig']['blacklist_enable']				?: 'Disable';
$pconfig['blacklist_lang']		= $pfb['bconfig']['blacklist_lang']				?: 'EN';
$pconfig['blacklist_selected']		= pfb_csv_list($pfb['bconfig']['blacklist_selected'] ?? NULL);
$pconfig['blacklist_freq']		= pfb_dnsbl_blacklist_frequency($pfb['bconfig']);
$pconfig['blacklist_logging']		= pfb_dnsbl_group_logging(pfb_dnsbl_blacklist_logging($pfb['bconfig']));

if (isset($blacklist_types)) {
	foreach ($blacklist_types as $type => $setting) {

		$pconfig['blacklist_' . $type] = array();
		if (isset($pfb['bconfig']['item'])) {
			foreach ($pfb['bconfig']['item'] as $item) {

				if ($item['xml'] == $type) {
					$pconfig['blacklist_' . $type] = explode(',', $item['selected']) ?: array();
					if (isset($setting['REG'])) {
						$pconfig['blacklist_' . $type . '_username'] = $item['username'] ?: '';
						$pconfig['blacklist_' . $type . '_password'] = $item['password'] ?: '';
					}
					continue;
				}
			}
		}
	}
}

// Select field options
$options_blacklist_enable	= ['Disable' => 'Disable', 'Enable' => 'Enable'];
$options_blacklist_lang		= ['EN' => 'English', 'DE' => 'German', 'FR' => 'French', 'IT' => 'Italian',
					'NL' => 'Dutch', 'PT' => 'Portuguese', 'ES' => 'Spanish', 'RU' => 'Russian'];
$options_blacklist_freq		= ['Never' => 'Never', '01hour' => 'Every hour', '02hours' => 'Every 2 hours', '03hours' => 'Every 3 hours',
					'04hours' => 'Every 4 hours', '06hours' => 'Every 6 hours', '08hours' => 'Every 8 hours',
					'12hours' => 'Every 12 hours', 'EveryDay' => 'Once a day', 'Weekly' => 'Weekly'];
$options_blacklist_logging	= ['default' => 'Default'] + pfb_dnsbl_mechanism_labels();

// Unconditional (not just inside the $_POST branch below): $input_errors is read
// at print_input_errors() on every GET page load too (issue #1496).
$savemsg = '';
$input_errors = array();

if ($_POST && !$_POST['enableall'] && !$_POST['disableall']) {

	$rowid		= 0;
	$a_list		= array();
	$config_mod	= FALSE;

	$pfb_write_failed = FALSE;

	// issue #4000: a crafted array where one value is read, or a list nesting a list, is refused (the typed calls below throw on it)
	$pfb_list_fields = array_fill_keys(preg_filter('/^/', 'blacklist_', array_keys($blacklist_types ?: [])), TRUE) + ['blacklist_selected' => TRUE];
	foreach ($pfb_list_fields + ['blacklist_enable' => FALSE, 'blacklist_lang' => FALSE] as $pfb_field => $pfb_is_list) {
		$pfb_value = $_POST[$pfb_field] ?? '';
		if (!is_string($pfb_value) && !($pfb_is_list && is_array($pfb_value) && !array_filter($pfb_value, 'is_array'))) {
			$input_errors[] = "DNSBL Category: the {$pfb_field} selection is invalid!";
			$_POST[$pfb_field] = '';
		}
	}

	if (isset($_POST['blacklist_enable']) || isset($_POST['blacklist_lang']) || isset($_POST['save'])) {
		$pfb_groups_on = array_filter(pfb_policy_dnsbl_groups());
		if (isset($_POST['blacklist_enable'])) {
			if (!array_key_exists($_POST['blacklist_enable'], $options_blacklist_enable)) {
				$_POST['blacklist_enable'] = 'Disable';
			}
			// issue #6101: this select saves on its own, so a first use stores the frequency that the form shows, and one in use without any its Never
			$pfb_freq = pfb_dnsbl_blacklist_frequency($pfb['bconfig']);
			if (empty($pfb['bconfig']['blacklist_freq']) && ($_POST['blacklist_enable'] === 'Enable' || $pfb_freq === 'Never')) {
				$pfb_posted = $_POST['blacklist_freq'] ?? NULL;
				$pfb['bconfig']['blacklist_freq'] = is_string($pfb_posted) && isset($options_blacklist_freq[$pfb_posted]) ? $pfb_posted : $pfb_freq;
				config_set_path('installedpackages/pfblockerngblacklist/blacklist_freq', $pfb['bconfig']['blacklist_freq']);
			}
			$pfb['bconfig']['blacklist_enable'] = $_POST['blacklist_enable'];
			// foreign key: pfblockerngblacklist not in registry; write directly
			config_set_path('installedpackages/pfblockerngblacklist/blacklist_enable', $pfb['bconfig']['blacklist_enable']);
			$config_mod = TRUE;
		}

		if (isset($_POST['blacklist_lang'])) {
			if (!array_key_exists($_POST['blacklist_lang'], $options_blacklist_lang)) {
				$_POST['blacklist_lang'] = 'EN';
			}
			$pfb['bconfig']['blacklist_lang'] = $_POST['blacklist_lang'];
			// foreign key: pfblockerngblacklist not in registry; write directly
			config_set_path('installedpackages/pfblockerngblacklist/blacklist_lang', $pfb['bconfig']['blacklist_lang']);
			$config_mod = TRUE;
		}

		if (isset($_POST['save'])) {

			// Validate Select field options
			$select_options = array (	'blacklist_enable'	=> 'Disable',
							'blacklist_lang'	=> 'EN',
							'blacklist_freq'	=> 'Never',
							'blacklist_logging'	=> 'default',
							);

			foreach ($select_options as $s_option => $s_default) {
				if (is_array($_POST[$s_option])) {
					$_POST[$s_option] = $s_default;
				}
				elseif (!array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
					$_POST[$s_option] = $s_default;
				}
			}

			// Validate Select field (array) options
			if (is_array($_POST['blacklist_selected'])) {
				foreach ($_POST['blacklist_selected'] as $post_option) {
					if (!array_key_exists($post_option, $blacklist_options)) {
						$_POST['blacklist_selected'] = '';
						break;
					}
				}
			}
			elseif (!array_key_exists($_POST['blacklist_selected'], $blacklist_options)) {
				$_POST['blacklist_selected'] = '';
			}

			// foreign keys: pfblockerngblacklist sub-keys not in registry; write directly
			if (isset($_POST['blacklist_selected'])) {
				$pfb['bconfig']['blacklist_selected']	= implode(',', (array)$_POST['blacklist_selected'])	?: '';
				config_set_path('installedpackages/pfblockerngblacklist/blacklist_selected', $pfb['bconfig']['blacklist_selected']);
			} else {
				$pfb['bconfig']['blacklist_selected']	= '';
				config_set_path('installedpackages/pfblockerngblacklist/blacklist_selected', $pfb['bconfig']['blacklist_selected']);
			}
			if (isset($_POST['blacklist_freq'])) {
				$pfb['bconfig']['blacklist_freq']	= $_POST['blacklist_freq']				?: '';
				config_set_path('installedpackages/pfblockerngblacklist/blacklist_freq', $pfb['bconfig']['blacklist_freq']);
			}
			if (isset($_POST['blacklist_logging'])) {
				$pfb['bconfig']['blacklist_logging']	= $_POST['blacklist_logging']				?: '';
				config_set_path('installedpackages/pfblockerngblacklist/blacklist_logging', $pfb['bconfig']['blacklist_logging']);
			}

			$config_mod = TRUE;
			foreach ($blacklist_types as $type => $setting) {
				$list = array();

				foreach (array('TITLE', 'XML', 'FEED', 'SIZE') as $value) {
					$lvalue = strtolower($value);	// Config variables must be in lowercase
					if (isset($blacklist_types[$type][$value])) {
						$list[$lvalue] = pfb_filter($blacklist_types[$type][$value], PFB_FILTER_HTML, 'Blacklist category');
					}
				}

				// Validate List Category selections
				$validate_categories =  array_flip($blacklist_types[$type]['CATEGORIES']);
				if (is_array($_POST['blacklist_' . $type])) {
					if (!empty($_POST['blacklist_' . $type])) {
						foreach ($_POST['blacklist_' . $type] as $validate) {
							if (!array_key_exists($validate, $validate_categories)) {
								$input_errors[] = "[ {$validate} ] is not a valid Selection!";
							}
						}
					}
				}
				else {
					if (!empty($_POST['blacklist_' . $type]) && !array_key_exists($_POST['blacklist_' . $type], $validate_categories)) {
						$input_errors[] = "[ {$_POST['blacklist_' . $type]} ] is not a valid Selection!";
					}
				}
				$list['selected'] = implode(',', (array)$_POST['blacklist_' . $type]) ?: '';

				if (isset($_POST['blacklist_' . $type . '_username'])) {
					$list['username'] = pfb_filter($_POST['blacklist_' . $type . '_username'], PFB_FILTER_HTML, 'Blacklist category');
				}

				if (isset($_POST['blacklist_' . $type . '_password'])) {
					if ($_POST['blacklist_' . $type . '_password'] == $_POST['blacklist_' . $type . '_password_confirm']) {
						if ($_POST['blacklist_' . $type . '_password'] != DMYPWD) {
							$list['password'] = pfb_filter($_POST['blacklist_' . $type . '_password'], PFB_FILTER_HTML, 'Blacklist category');
						}
					} else {
						$input_errors[] = "[ {$setting['TITLE']} ] The password does not match the confirm password!";
					}
				}

				$a_list[] = $list;
			}
			$pfb['bconfig']['item'] = $a_list;
			// foreign structure: pfblockerngblacklist/item is a dynamic per-type list blob, not in registry
			config_set_path('installedpackages/pfblockerngblacklist/item', $pfb['bconfig']['item']);

			// Check for Large category selections and show savemsg
			foreach ($blacklist_types as $type => $setting) {
				if (isset($_POST['blacklist_' . $type])) {
					foreach (array('porn', 'adult', 'prime') as $cat) {
						if (in_array($cat, (array) $_POST['blacklist_' . $type])) {
							$savemsg .= "{$type} category [ " . ucfirst($cat) . " ] enabled.BR";
						}
					}
				}
			}
			if ($savemsg) {
				$savemsg .= 'BR Large categories selected: these can use a lot of memory, especially with Wildcard Blocking on.';
			}
		}

		// issue #1496: $input_errors is now unconditionally an array (see top-of-file
		// init) -- isset() would always be TRUE and permanently block save; empty()
		// preserves the original "no errors were recorded" semantics.
		foreach (array_keys(array_diff_key($pfb_groups_on, array_filter(pfb_policy_dnsbl_groups()))) as $pfb_group_off) {	// issue #1621
			$pfb_in_policy = pfb_policy_dnsbl_group_refusal((string) $pfb_group_off);
			if ($pfb_in_policy !== NULL) {
				$input_errors[] = 'DNSBL Category: ' . htmlspecialchars($pfb_in_policy, ENT_NOQUOTES);
			}
		}
		if ($config_mod && empty($input_errors)) {
			$pfb_written = write_config('[ pfBlockerNG ] save DNSBL Category settings');
			$pfb_write_failed = pfb_dns_config_write_failed($pfb_written);
		}
		if ($pfb_write_failed) {
			$input_errors[] = 'DNSBL Category: the configuration could not be written, so these settings were not saved. Save again in a moment.';
		} elseif ($config_mod && empty($input_errors)) {
			pfb_core_settings_changed(NULL, TRUE);	// Core's scheduler reads these fields; a failure never undoes the save
			pfb_mark_pending_changes();	// applies on the next Update, not on save
			if ($savemsg) {
				header("Location: /pfblockerng/pfblockerng_blacklist.php?savemsg=" . urlencode($savemsg));
			} else {
				header('Location: /pfblockerng/pfblockerng_blacklist.php');
			}
			exit;
		}
	}
}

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

if (isset($_REQUEST['savemsg'])) {
	$savemsg = str_replace('BR', '<br />', htmlspecialchars($_REQUEST['savemsg']));
	print_info_box($savemsg, 'info');
}

// Create Form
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
	$options_blacklist_enable
))->setHelp('<p>Enable category-based domain blocking.</p>'
		. '<p>Changing this setting saves the page immediately.</p>'
		. '<p>To also block subdomains of listed domains, enable <strong>Wildcard Blocking</strong> on <strong>DNS</strong> &gt; <strong>DNSBL</strong>.</p>')
  ->setAttribute('style', 'width: auto');

if (!empty($blacklist_types)) {
	$section->addInput(new Form_Select(
		'blacklist_selected',
		gettext('Category Providers'),
		$pconfig['blacklist_selected'],
		$blacklist_options,
		TRUE
	))->setHelp('Select the category providers to use.')
	  ->setAttribute('size', count($blacklist_types) ?: 1)
	  ->setAttribute('style', 'width: auto');
}
else {
	$section->addInput(new Form_StaticText(
		NULL,
		'<span class="text-danger">No category providers are installed.</span>'
	));
}

$section->addInput(new Form_Select(
	'blacklist_lang',
	gettext('Language'),
	$pconfig['blacklist_lang'],
	$options_blacklist_lang
))->setHelp('Default: <strong>English</strong><br />
	Select the language setting. Not all languages have been fully translated.')
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'blacklist_freq',
	gettext('Update Frequency'),
	$pconfig['blacklist_freq'],
	$options_blacklist_freq
))->setHelp('Default: <strong>Once a day</strong><br />
	Select how often to check for new category databases, which are downloaded only when they changed. Uses <strong>Default Schedule</strong> on <strong>General</strong>.')
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'blacklist_logging',
	'Logging/Blocking Mode',
	$pconfig['blacklist_logging'],
	$options_blacklist_logging
))->setHelp('<strong>Default</strong> follows the <strong>Global Logging/Blocking Mode</strong> on <strong>DNS</strong> &gt; <strong>DNSBL</strong>; an explicit choice applies to <strong>DNSBL Category</strong> only.<br />'
	. pfb_dnsbl_mechanism_help()
	. 'Set <strong>Run Scope</strong> to <strong>DNSBL</strong> or <strong>Both</strong>, then use <strong>Run Now</strong>.')
  ->setAttribute('style', 'width: auto');

$form->add($section);

foreach ($blacklist_types as $type => $setting) {

	$sec_status = SEC_CLOSED;
	if ($pconfig['blacklist_enable'] != 'Disable' && in_array($type, $pconfig['blacklist_selected'])) {
		$sec_status = SEC_OPEN;
	}

	$section = new Form_Section($setting['TITLE'], $setting['XML'], COLLAPSIBLE|$sec_status);

	$lic_txt = 'Licence';
	if (isset($setting['REG'])) {
		$lic_txt = '- Subscription required';
	}

	$section->addInput(new Form_StaticText(
		gettext('Links'),
		"<a href=\"{$setting['WEBSITE']}\" target=\"_blank\" rel=\"noopener noreferrer\"><i class=\"fa-solid fa-globe\"></i>&nbsp;{$setting['TITLE']} Summary</a>&emsp;"
		. "<a href=\"{$setting['LICENSE']}\" target=\"_blank\" rel=\"noopener noreferrer\"><i class=\"fa-solid fa-globe\"></i>&nbsp;{$setting['TITLE']} {$lic_txt}</a>"
	));

	// Add username/password fields if required
	if (isset($setting['REG'])) {
		$section->addInput(new Form_Input(
			'blacklist_' . $type . '_username',
			NULL,
			'text',
			$pconfig['blacklist_' . $type . '_username'],
			['placeholder' => 'Enter the username']
		))->setHelp('Username')
		  ->setAttribute('autocomplete', 'off');

		$section->addPassword(new Form_Input(
			'blacklist_' . $type . '_password',
			NULL,
			'password',
			$pconfig['blacklist_' . $type . '_password'],
			['placeholder' => 'Enter the password']
		))
		  ->setAttribute('autocomplete', 'off');
	}

	// Build array of Blacklist categories and descriptions by language
	$data = array();
	// issue #1497: read at 469/474 if a malformed feed ever orders a DESC/NAME
	// line before its NAME: line; every real feed has NAME: first per line.
	$cat = array();
	if (isset($blacklist_types[$type]['CONTENTS']) && !empty($blacklist_types[$type]['CONTENTS'])) {
		foreach ($blacklist_types[$type]['CONTENTS'] as $line) {

			if (strpos($line, 'NAME:') !== FALSE) {
				$cat = array_map('trim', explode(':', $line));
				if (strpos($cat[1], '/') !== FALSE) {
					$cat[1] = strstr($cat[1], '/', TRUE);
				}
			}
			elseif (strpos($line, 'DESC') !== FALSE) {
				$desc = explode(':', $line);
				$desc[0] = trim(strstr($desc[0], ' ', FALSE));
				$data[$cat[1]][$desc[0]][0]= trim($desc[1]);
			}
			elseif (strpos($line, 'NAME ') !== FALSE) {
				$name = explode(':', $line);
				$name[0] = trim(strstr($name[0], ' ', FALSE));
				$data[$cat[1]][$name[0]][1] = trim($name[1]);
			}
		}
	}

	ksort($data, SORT_NATURAL);
	foreach ($data as $category => $info) {

		// issue #1777: most providers document a DESC/NAME line for only a
		// subset of languages per category -- $l/$e guard the missing-index
		// read; the EN fallback below is load-bearing (an empty translation
		// must still fall back to EN -- pfb_is_empty, issue #1792, so a
		// translation of literally '0' is kept, never treated as absent).
		$l = $info[$pconfig['blacklist_lang']] ?? array();
		$e = $info['EN'] ?? array();
		$category_lang = pfb_is_empty($l[1] ?? NULL) ? ($e[1] ?? '') : $l[1];

		$selected = FALSE;
		if (isset($_POST['enableall'][$type])) {
			$selected = TRUE; 
		}
		elseif (isset($_POST['disableall'][$type])) {
			$selected = FALSE;
		}
		elseif (in_array($category, $pconfig['blacklist_' . $type])) {
			$selected = TRUE;
		}

		$group = new Form_Group(NULL);
		$group->add(new Form_Checkbox(
			'blacklist_' . $type . '[]',
			'',
			NULL,
			$selected,
			$category
		))->setWidth(1)
		  ->setAttribute('title', "Select to enable [ {$setting['TITLE']} - {$category_lang} ] category | {$category}")
		  ->addClass('multi')->setAttribute('id');

		$group->add(new Form_StaticText(
			'',
			$category_lang
		));

		$group->add(new Form_StaticText(
			'',
			// issue #1792: same honest fallback as $category_lang above.
			pfb_is_empty($l[0] ?? NULL) ? ($e[0] ?? '') : $l[0]
		))->setWidth(7);

		$section->add($group);
	}

	$group = new Form_Group(NULL);
	$btnenableall = new Form_Button(
		'enableall[' . $type . ']',
		gettext('Enable All'),
		NULL,
		'fa-solid fa-toggle-on'
	);
	$btnenableall->removeClass('btn-primary')->addClass('btn-primary btn-xs');

	$btndisableall = new Form_Button(
		'disableall[' . $type . ']',
		gettext('Disable All'),
		NULL,
		'fa-solid fa-toggle-off'
	);
	$btndisableall->removeClass('btn-primary')->addClass('btn-primary btn-xs');

	$group->add(new Form_StaticText(
		'',
		$btnenableall . '&emsp;' . $btndisableall
	));
	$section->add($group);
	$form->add($section);
}

print($form);
print_callout('<p>Saved changes are applied automatically at a schedule check, normally within 15 minutes while pfBlockerNG is enabled. To apply them now, open <strong>Update</strong> and use <strong>Run Now</strong>.</p>
		<p>DNSBL Category feeds are processed before DNSBL groups. To process a DNSBL group first, set its <strong>Group Order</strong> to <strong>Primary</strong>.</p>');
?>

<script type="text/javascript">
//<![CDATA[

events.push(function() {

	$('#blacklist_enable').change(function() {
		$('form').submit();
	});
	$('#blacklist_lang').change(function() {
		$('form').submit();
	});
})

//]]>
</script>

<?php include('foot.inc');?>
