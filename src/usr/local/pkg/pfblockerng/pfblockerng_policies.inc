<?php
/*
 * pfblockerng_policies.inc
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

// The Users, User Groups and Group Policies of DNS > User Groups and DNS > Group Policies (issue #1621). They are one value, Core's
// settings projection policy/clients (pfb_core_policy_clients_settings()): a page changes it, Core checks the
// change, and the next Update applies it.

const PFB_USER_GROUPS_PAGE = '/pfblockerng/pfblockerng_user_groups.php';
const PFB_GROUP_POLICIES_PAGE = '/pfblockerng/pfblockerng_group_policies.php';

/** What the pages call each kind of entry, and the field that identifies one. */
const PFB_POLICY_KINDS = ['users' => ['User', 'name'], 'userGroups' => ['User Group', 'id'], 'policies' => ['Group Policy', 'id']];

/** What the pages call the fields of policy/clients. */
const PFB_POLICY_LABELS = [
	'name'                  => 'Name',
	'identifiers'           => 'Addresses',
	'users'                 => 'Users',
	'networks'              => 'Addresses and Networks',
	'aliases'               => 'Aliases',
	'userGroups'            => 'User Groups',
	'schedule'              => 'Schedule',
	'enabled'               => 'Enabled',
	'bypassAll'             => 'Bypass All',
	'dnsblGroups'           => 'DNSBL Groups',
	'permit'                => 'Permitted Domains',
	'deny'                  => 'Denied Domains',
	'permitRegex'           => 'Permitted Regular Expressions',
	'denyRegex'             => 'Denied Regular Expressions',
	'regex'                 => 'Regex List',
	'tldWildcard'           => 'Wildcard Blocking',
	'tldExclusions'         => 'Wildcard Blocking Exclusions',
	'tldAllow'              => 'TLD Allow',
	'tldAllowList'          => 'TLD Allow List',
	'top1m'                 => 'TOP1M',
	'top1mCount'            => 'TOP1M Domain Count',
	'top1mInclusions'       => 'TOP1M TLDs',
	'idnMode'               => 'IDN Blocking',
	'idnBlockMalicious'     => 'Block Malicious IDN',
	'idnEscalateSuspicious' => 'Block Suspicious IDN',
	'cnameValidation'       => 'CNAME Validation',
	'noAaaa'                => 'No AAAA',
	'noAaaaList'            => 'No AAAA Domains',
	'safeSearch'            => 'SafeSearch',
	'safeSearchYoutube'     => 'YouTube Restrictions',
	'safeSearchDoh'         => 'Block DNS over HTTPS Servers',
	'safeSearchDohList'     => 'DNS over HTTPS Servers',
	'logging'               => 'Block Response and Logging',
	'ztaMode'               => 'Zero Trust Mode',
	'ztaExempt'             => 'Zero Trust Exempt Destinations',
	'ztaShared'             => 'Zero Trust Shared Lookups',
	'policyOnlyGroups'      => 'DNSBL Groups for Policies Only',
];

/** The lists of a policy that are typed one entry per line. */
const PFB_POLICY_TEXT_LISTS = ['permit', 'deny', 'permitRegex', 'denyRegex', 'tldExclusions', 'tldAllowList', 'top1mInclusions', 'noAaaaList'];

/** What to tell the administrator when the stored Users, User Groups and Group Policies cannot be read; NULL when they can, or none are stored. */
function pfb_policy_clients_fault(): ?string {
	return array_filter(pfb_core_policy_clients_settings()) === [] && pfb_core_table_text('dnsbl/pfb_client_policies') !== ''
		? gettext('The stored Users, User Groups and Group Policies cannot be read, so none is shown and none can be saved. Restore a configuration backup.') : NULL;
}

/**
 * Store what $change makes of the Users, User Groups and Group Policies, once Core accepts it. Core is told, and
 * the next Update applies it.
 *
 * @param callable(array<string, list<array<string, mixed>>>): (array<string, list<array<string, mixed>>>|string) $change the stored ones => the new ones, or why not
 * @param string $coreDir the package's Core folder (a test points it at a stand-in)
 * @return list<string> why nothing was stored; none when it was, or when nothing changed
 */
function pfb_policy_clients_change(callable $change, string $description, string $coreDir = PFB_CORE_DIR): array {
	$now = pfb_core_policy_clients_settings();
	if (($fault = pfb_policy_clients_fault()) !== NULL) {
		return [$fault];
	}
	$wanted = $change($now);
	if (is_string($wanted)) {
		return [$wanted];
	}
	$wanted = pfb_core_table_ordered($wanted, pfb_core_policy_clients_fields());
	if ($wanted === $now) {
		return [];
	}
	$errors = pfb_policy_clients_check($now, $wanted, $coreDir);
	if ($errors !== []) {
		return $errors;
	}
	PfbConfig::write('dnsbl/pfb_client_policies', pfb_core_policy_clients_stored($wanted));
	if (pfb_dns_config_write_failed(write_config("pfBlockerNG: {$description}"))) {
		return [gettext('The configuration could not be written, so nothing was saved. Save again in a moment.')];
	}
	pfb_mark_pending_changes();
	pfb_core_settings_changed(NULL, TRUE);
	return [];
}

/**
 * Core's verdict on $wanted in place of $now, by `pfb-core --check-settings`, which needs no running Core. It gets no more of the other
 * settings than a policy depends on.
 *
 * @return list<string> what it refuses, or why it could not say
 */
function pfb_policy_clients_check(array $now, array $wanted, string $coreDir): array {
	$binary = pfb_core_binary($coreDir);
	if ($binary === NULL) {
		return [gettext('The change could not be checked, so nothing was saved: a pfBlockerNG program is missing. Reinstall the package.')];
	}
	$groups = array_map(static fn(array $g): array => ['name' => $g['name'], 'action' => $g['action']], pfb_core_feed_groups('feeds/dnsbl', 'pfb_core_interface_addresses'));
	$schedule = pfb_policy_category_settings();
	$files = [];
	foreach ([$now, $wanted] as $clients) {
		$file = tmpfile();
		$json = json_encode(['feeds/dnsbl' => ['groups' => array_values($groups)], 'schedule' => $schedule, 'policy/clients' => $clients,
			'dns' => ['regexCap' => PfbConfig::read('dnsbl/pfb_regex_cap') === PfbToggle::On]], JSON_UNESCAPED_UNICODE);
		if ($file === FALSE || $json === FALSE || fwrite($file, $json) !== strlen($json)) {
			return [gettext('The change could not be checked, so nothing was saved: there is no room for a temporary file.')];
		}
		$files[] = $file;
	}
	[$current, $candidate] = array_map(static fn($file): string => escapeshellarg(stream_get_meta_data($file)['uri']), $files);
	exec('/usr/bin/timeout -s TERM -k 1 10 ' . escapeshellarg($binary) . " --check-settings --current-settings {$current} < {$candidate} 2>/dev/null", $output, $status);
	$refused = json_decode(implode('', $output), TRUE)['fieldErrors'] ?? NULL;
	if ($status === 0) {
		return [];
	}
	if ($status !== 1 || !is_array($refused) || $refused === []) {
		return [sprintf(gettext('The change could not be checked, so nothing was saved (exit status %d).'), $status)];
	}
	return array_map(static fn(array $f): string => pfb_policy_error_text($f['field'], $f['message'], $wanted), $refused);
}

/** A refusal of Core with the page's names for the entry and the field of $clients it is about, and the value there. */
function pfb_policy_error_text(string $field, string $message, array $clients): string {
	if (str_starts_with($field, 'policy/clients.policyOnlyGroups[')) {
		return PFB_POLICY_LABELS['policyOnlyGroups'] . ": {$message}";
	}
	if (preg_match('/^policy\/clients\.(users|userGroups|policies)\[(\d+)\]\.(\w+)(?:\[(\d+)\]\.(\w+))?$/D', $field, $m) !== 1 || !isset($clients[$m[1]][$m[2]])) {
		return "{$field}: {$message}";
	}
	$entry = $clients[$m[1]][$m[2]];
	$text = PFB_POLICY_KINDS[$m[1]][0] . " \"{$entry['name']}\", " . (PFB_POLICY_LABELS[$m[3]] ?? $m[3]);
	if (isset($m[5])) {
		$value = $entry[$m[3]][$m[4]][$m[5]] ?? '';
		$text .= ' "' . ($m[3] === 'userGroups' ? array_column($clients['userGroups'], 'name', 'id')[$value] ?? $value : $value) . '"';
	}
	return "{$text}: {$message}";
}

/** The Blacklist categories of `schedule`, with no more than which are on. @return array<string, mixed> */
function pfb_policy_category_settings(): array {
	$blacklist = PfbConfig::readSection('installedpackages/pfblockerngblacklist');
	return ['categoryUpdates' => !empty($blacklist['blacklist_enable']) && $blacklist['blacklist_enable'] !== 'Disable',
		'categoryProviders' => array_values(array_map(static fn(array $p): array => ['id' => $p['id'], 'title' => $p['title'], 'selected' => $p['selected']],
			pfb_core_schedule_providers($blacklist)))];
}

/** The DNSBL groups a policy can name, the Blacklist categories last, and whether each is on. @return array<string, bool> */
function pfb_policy_dnsbl_groups(): array {
	$groups = array_map(static fn(string $action): bool => $action === 'unbound',
		array_column(pfb_core_feed_groups('feeds/dnsbl', 'pfb_core_interface_addresses'), 'action', 'name'));
	$categories = pfb_policy_category_settings();
	foreach ($categories['categoryProviders'] as $provider) {
		if ($provider['title'] !== '') {
			$groups[$provider['title']] = !empty($groups[$provider['title']]) || ($categories['categoryUpdates'] && $provider['selected']); // a feed group may have its name
		}
	}
	return $groups;
}

/**
 * The name and description of a posted entry of $kind, as they are stored, and what is wrong with them.
 *
 * @return array{0: array{name: string, description: string}, 1: list<string>}
 */
function pfb_policy_posted_names(array $post): array {
	$entry = ['name' => pfb_sanitize_text($post['name'] ?? ''), 'description' => pfb_sanitize_text($post['description'] ?? '')];
	$errors = [];
	if (preg_match('/^[^<>"]{1,128}$/Du', $entry['name']) !== 1) {
		$errors[] = gettext('Name must be 1 to 128 characters, without <, > or ".');
	}
	if (preg_match('/[<>"]/', $entry['description']) === 1) {
		$errors[] = gettext('Description must not hold <, > or ".');
	}
	return [$entry, $errors];
}

/** Whether a posted form has text in each field, but a list of texts in those of $lists, which an empty selection leaves out. */
function pfb_policy_post_valid(array $post, array $lists = []): bool {
	foreach ($post as $field => $value) {
		$values = in_array($field, $lists, TRUE) ? $value : [$value];
		if (!is_array($values) || array_filter($values, 'is_string') !== $values) {
			return FALSE;
		}
	}
	return TRUE;
}

/** What a form posts back as `seen`: which version of $entry it was opened on. */
function pfb_policy_seen(array $entry): string {
	return hash('sha256', (string) json_encode($entry));
}

/**
 * $entries, those of $kind, with $entry in place of the one $post was opened on (`loaded`, which names it, and `seen`), or last when it is
 * a new one. A text says why not: another save removed or changed it since.
 *
 * @param list<array<string, mixed>> $entries
 * @return list<array<string, mixed>>|string
 */
function pfb_policy_put(array $entries, string $kind, array $post, array $entry): array|string {
	$loaded = $post['loaded'] ?? '';
	$at = $loaded === '' ? count($entries) : array_search($loaded, array_column($entries, PFB_POLICY_KINDS[$kind][1]), TRUE);
	if ($at === FALSE) {
		return pfb_policy_gone_form($kind);
	}
	if ($loaded !== '' && isset($post['seen']) && $post['seen'] !== pfb_policy_seen($entries[$at])) {
		return sprintf(gettext('The %s was changed by another save, so nothing was saved. Open it again to edit it.'), PFB_POLICY_KINDS[$kind][0]);
	}
	$entries[$at] = $entry;
	return $entries;
}

/** The reason when the entry a form was opened on is no longer there. A User is known by its name, so a renamed one is gone too. */
function pfb_policy_gone(string $kind): string {
	return sprintf($kind === 'users' ? gettext('The %s was removed or renamed by another save, so nothing was saved.')
		: gettext('The %s was removed by another save, so nothing was saved.'), PFB_POLICY_KINDS[$kind][0]);
}

/** The refusal of a form whose entry is no longer there: pfb_policy_form_loaded() makes the next save do what it says. */
function pfb_policy_gone_form(string $kind): string {
	$renamed = $kind === 'users' ? gettext('If it was renamed, edit it under its new name.') . ' ' : '';
	return pfb_policy_gone($kind) . " {$renamed}" . sprintf(gettext('Save again to store it as a new %s.'), PFB_POLICY_KINDS[$kind][0]);
}

/**
 * The entry of $kind that a refused form is shown for: the one it was opened on, or '' (a new one) once that is gone.
 *
 * @param array<mixed> $post
 * @param list<string> $errors why it was refused
 */
function pfb_policy_form_loaded(string $kind, array $post, array $errors): string {
	return is_string($post['loaded'] ?? NULL) && !in_array(pfb_policy_gone_form($kind), $errors, TRUE) ? $post['loaded'] : '';
}

/**
 * An address, a network or, with $mac, a MAC address as Core spells it; or why it is none.
 *
 * @return array{0: ?string, 1: string}
 */
function pfb_policy_identifier(string $text, bool $mac): array {
	if (preg_match('/^[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}$/Di', $text) === 1) {
		return $mac ? [strtolower(str_replace('-', ':', $text)), ''] : [NULL, gettext('a MAC address can only be an address of a User')];
	}
	[$address, $bits] = explode('/', $text, 2) + [1 => NULL];
	$packed = str_contains($address, '%') ? FALSE : @inet_pton($address);
	if ($packed === FALSE || ($bits !== NULL && (!ctype_digit($bits) || (int) $bits > strlen($packed) * 8))) {
		return [NULL, $mac ? gettext('not an IP address, a network or a MAC address') : gettext('not an IP address or a network')];
	}
	$address = (string) inet_ntop($packed);
	if ($bits === NULL) {
		return [$address, ''];
	}
	$bits = (int) $bits;
	$network = '';
	foreach (str_split($packed) as $i => $byte) {
		$network .= chr(ord($byte) & (0xff00 >> max(0, min(8, $bits - $i * 8))) & 0xff);
	}
	if ($network !== $packed) {
		return [NULL, sprintf(gettext('use %1$s for the network, or %2$s for the one address'), inet_ntop($network) . "/{$bits}", $address)];
	}
	return ["{$address}/{$bits}", ''];
}

/**
 * The addresses of a text area, one per line.
 *
 * @return array{0: list<array<string, string>>, 1: list<string>} the list, each value under $key, and what is wrong
 */
function pfb_policy_identifiers_parse(string $text, string $key, string $label, bool $mac): array {
	$values = $errors = [];
	foreach (pfb_policy_lines($text) as $n => $line) {
		[$value, $why] = pfb_policy_identifier($line, $mac);
		if ($value === NULL) {
			$errors[] = sprintf(gettext('%1$s, line %2$d, "%3$s": %4$s.'), $label, $n, $line, $why);
		} else {
			$values[$value] = [$key => $value];
		}
	}
	return [array_values($values), $errors];
}

/** The lines of a text area that hold something, without the space around them, by their number. @return array<int, string> */
function pfb_policy_lines(string $text): array {
	$lines = array_map('pfb_sanitize_text', explode("\n", pfb_sanitize_text_area($text)));
	return array_filter(array_combine(range(1, count($lines)), $lines), static fn(string $line): bool => $line !== '');
}

/**
 * A list of a policy from its text area: each entry once, as Core spells it.
 *
 * @return array{0: list<array<string, string>>, 1: list<string>} the list, and what is wrong
 */
function pfb_policy_list_parse(string $list, string $text): array {
	[$key, [$key => [, , $valid]]] = pfb_core_policy_content_fields()[$list][2];
	$values = $errors = [];
	foreach (pfb_policy_lines($text) as $n => $line) {
		$value = match ($list) {
			'permitRegex', 'denyRegex' => $line,
			'noAaaaList' => str_contains($line, '#') ? '' : pfb_core_noaaaa_entry($line) ?? '',
			'tldAllowList', 'top1mInclusions', 'tldExclusions' => pfb_idn_to_ascii_wildcard(trim($line, '.')),
			default => rtrim(pfb_idn_to_ascii_wildcard(rtrim($line, '.')), '.'),
		};
		$value = in_array($list, ['permitRegex', 'denyRegex'], TRUE) ? $value : strtolower($value);
		$name = in_array($list, ['permitRegex', 'denyRegex', 'noAaaaList'], TRUE) || preg_match('/^[a-z0-9_.-]+$/D', $value) === 1;
		if (!$name || !$valid($value)) {
			$errors[] = sprintf(gettext('%1$s, line %2$d, "%3$s": not a valid entry. Enter one per line, without comments.'), PFB_POLICY_LABELS[$list], $n, $line);
		} else {
			$values[$value] = [$key => $value];
		}
	}
	return [array_values($values), $errors];
}

/**
 * Store a User as its editor posts it: `loaded` the name it was opened on ('' for a new one), `seen` (pfb_policy_seen()), `name`, `description` and `identifiers`, one
 * per line. The User Groups it is in keep it under its new name.
 *
 * @param array<mixed> $post
 * @return list<string> why it was not stored; none when it was
 */
function pfb_policy_user_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post)) {
		return [gettext('Invalid value submitted.')];
	}
	$loaded = $post['loaded'] ?? '';
	[$user, $errors] = pfb_policy_posted_names($post);
	[$user['identifiers'], $wrong] = pfb_policy_identifiers_parse($post['identifiers'] ?? '', 'identifier', PFB_POLICY_LABELS['identifiers'], TRUE);
	if (($errors = array_merge($errors, $wrong)) !== []) {
		return $errors;
	}
	return pfb_policy_clients_change(static function (array $clients) use ($post, $loaded, $user): array|string {
		$users = pfb_policy_put($clients['users'], 'users', $post, $user);
		if (is_string($users)) {
			return $users;
		}
		$clients['users'] = $users;
		foreach ($clients['userGroups'] as $i => $group) {
			foreach ($group['users'] as $j => $member) {
				if ($member['user'] === $loaded) {
					$clients['userGroups'][$i]['users'][$j]['user'] = $user['name'];
				}
			}
		}
		return $clients;
	}, "saved User {$user['name']}", $coreDir);
}

/**
 * Store a User Group as its editor posts it: `loaded` its ID ('' for a new one), `seen` (pfb_policy_seen()), `name`, `description`, `users` and `aliases` (lists of
 * names) and `networks`, one per line. An alias the group does not have yet is one that is there, and needs `confirm_empty` while it has no
 * members.
 *
 * @param array<mixed> $post
 * @return list<string> why it was not stored; none when it was
 */
function pfb_policy_user_group_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post, ['users', 'aliases'])) {
		return [gettext('Invalid value submitted.')];
	}
	$loaded = $post['loaded'] ?? '';
	[$names, $errors] = pfb_policy_posted_names($post);
	[$networks, $wrong] = pfb_policy_identifiers_parse($post['networks'] ?? '', 'network', PFB_POLICY_LABELS['networks'], FALSE);
	$errors = array_merge($errors, $wrong);
	$aliases = array_values(array_unique($post['aliases'] ?? []));
	$stored = array_column(pfb_core_policy_clients_settings()['userGroups'], 'aliases', 'id')[$loaded] ?? [];
	$members = pfb_core_client_policy_aliases();
	foreach (array_diff($aliases, array_column($stored, 'alias')) as $alias) {
		if (!in_array($alias, pfb_policy_alias_names(), TRUE)) {
			$errors[] = sprintf(gettext('The Host or Network alias "%s" does not exist.'), $alias);
		} elseif (!isset($members->{$alias})) {
			$errors[] = sprintf(gettext('The alias "%s" cannot be read, so nothing was saved. Try again in a moment.'), $alias);
		} elseif (!isset($post['confirm_empty']) && $members->{$alias} === []) {
			$errors[] = sprintf(gettext('The alias "%s" has no members now, so it matches no client. To store it, confirm it below the aliases.'), $alias);
		}
	}
	if ($errors !== []) {
		return $errors;
	}
	$group = ['id' => $loaded !== '' ? $loaded : bin2hex(random_bytes(8))] + $names + [
		'users'    => array_map(static fn(string $v): array => ['user' => $v], array_values(array_unique($post['users'] ?? []))),
		'networks' => $networks,
		'aliases'  => array_map(static fn(string $v): array => ['alias' => $v, 'label' => ''], $aliases),
	];
	return pfb_policy_clients_change(static function (array $clients) use ($post, $group): array|string {
		$groups = pfb_policy_put($clients['userGroups'], 'userGroups', $post, $group);
		return is_string($groups) ? $groups : ['userGroups' => $groups] + $clients;
	}, "saved User Group {$group['name']}", $coreDir);
}

/**
 * The content of a posted policy, and what is wrong with it. A rule for a whole public suffix (`.xyz`, `.co.uk`) that $stored does not
 * have needs `confirm_suffix`, and a DNS over HTTPS server it does not have is one of $servers.
 *
 * @param array<string, mixed> $post
 * @param array<string, mixed> $stored the policy as it is stored; [] for a new one
 * @param list<string> $servers pfb_policy_doh_servers()
 * @return array{0: array<string, mixed>, 1: list<string>}
 */
function pfb_policy_content_parse(array $post, array $stored, array $servers): array {
	$content = ['dnsblGroups' => array_map(static fn(string $v): array => ['group' => $v], array_values(array_unique($post['dnsblGroups'] ?? [])))];
	$errors = [];
	foreach (pfb_core_policy_content_fields() as $field => $spec) {
		[$kind, $arg] = [$spec[1] ?? '', $spec[2] ?? NULL];
		$label = PFB_POLICY_LABELS[$field];
		$value = $post[$field] ?? '';
		if (in_array($field, PFB_POLICY_TEXT_LISTS, TRUE)) {
			[$content[$field], $wrong] = pfb_policy_list_parse($field, $value);
			$errors = array_merge($errors, $wrong);
		} elseif ($field === 'safeSearchDohList') {
			$hosts = array_values(array_unique($post[$field] ?? []));
			$content[$field] = array_map(static fn(string $v): array => ['host' => $v], $hosts);
			foreach (array_diff($hosts, $servers, array_column($stored[$field] ?? [], 'host')) as $host) {
				$errors[] = sprintf(gettext('%1$s: "%2$s" is not in the list.'), $label, $host);
			}
		} elseif ($kind === 'toggle') {
			$content[$field] = $value !== '';
		} elseif ($kind === 'range') {
			$content[$field] = (int) $value;
			if (!ctype_digit($value) || $content[$field] < $arg[0] || $content[$field] > $arg[1]) {
				$errors[] = sprintf(gettext('%1$s must be a whole number from %2$d to %3$d.'), $label, $arg[0], $arg[1]);
			}
		} elseif ($field === 'ztaExempt') {
			$content[$field] = $value;
			if ($value !== '' && $value !== ($stored[$field] ?? '') && !in_array($value, pfb_policy_alias_names(), TRUE)) {
				$errors[] = sprintf(gettext('The Host or Network alias "%s" does not exist.'), $value);
			}
		} else {
			$content[$field] = $value;
			if (!array_key_exists($value, $arg)) {
				$errors[] = sprintf(gettext('%s: select one of the options.'), $label);
			}
		}
	}
	foreach (isset($post['confirm_suffix']) ? [] : ['permit', 'deny'] as $field) {
		$known = array_column($stored[$field] ?? [], 'domain');
		foreach (pfb_policy_lines($post[$field] ?? '') as $n => $line) {
			[$rule] = pfb_policy_list_parse($field, $line)[0] + [['domain' => '']];
			$rule = $rule['domain'];
			if (str_starts_with($rule, '.') && !in_array($rule, $known, TRUE) && pfb_alerts_exact_is_suffix(substr($rule, 1)) !== FALSE) {
				$errors[] = sprintf(gettext('%1$s, line %2$d: "%3$s" covers every domain of that suffix. To store it, confirm it below the lists.'), PFB_POLICY_LABELS[$field], $n, $rule);
			}
		}
	}
	return [$content, $errors];
}

/**
 * Store a Group Policy as its editor posts it: `loaded` its ID ('' for a new one, which goes last, above Baseline), `seen` (pfb_policy_seen()), `userGroups` (a list of
 * IDs), and its other fields by their names in pfb_core_policy_clients_fields(), the typed lists one entry per line.
 *
 * @param array<mixed> $post
 * @return list<string> why it was not stored; none when it was
 */
function pfb_policy_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post, ['userGroups', 'dnsblGroups', 'safeSearchDohList'])) {
		return [gettext('Invalid value submitted.')];
	}
	$loaded = $post['loaded'] ?? '';
	$stored = array_column(pfb_core_policy_clients_settings()['policies'], NULL, 'id')[$loaded] ?? [];
	[$names, $errors] = pfb_policy_posted_names($post);
	[$content, $wrong] = pfb_policy_content_parse($post, $stored, pfb_policy_doh_servers($coreDir));
	$errors = array_merge($errors, $wrong);
	$schedule = $post['schedule'] ?? '';
	if ($schedule !== '' && $schedule !== ($stored['schedule'] ?? '') && !isset(((array) pfb_core_client_policy_schedules())[$schedule])) {
		$errors[] = sprintf(gettext('The Schedule "%s" does not exist.'), $schedule);
	}
	if ($errors !== []) {
		return $errors;
	}
	$policy = ['id' => $loaded !== '' ? $loaded : bin2hex(random_bytes(8))] + $names + [
		'enabled'       => isset($post['enabled']),
		'userGroups'    => array_map(static fn(string $v): array => ['group' => $v], array_values(array_unique($post['userGroups'] ?? []))),
		'schedule'      => $schedule,
		'scheduleLabel' => '',
		'bypassAll'     => isset($post['bypassAll']),
	] + $content;
	return pfb_policy_clients_change(static function (array $clients) use ($post, $policy): array|string {
		$policies = pfb_policy_put($clients['policies'], 'policies', $post, $policy);
		return is_string($policies) ? $policies : ['policies' => $policies] + $clients;
	}, "saved Group Policy {$policy['name']}", $coreDir);
}

/**
 * Store the DNSBL groups that only policies use, which Baseline leaves out.
 *
 * @param array<mixed> $post `policyOnlyGroups`, a list of names, and `seen`, which version of the stored list the form was opened on
 * @return list<string> why they were not stored; none when they were
 */
function pfb_policy_only_groups_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post, ['policyOnlyGroups'])) {
		return [gettext('Invalid value submitted.')];
	}
	$groups = array_map(static fn(string $v): array => ['group' => $v], array_values(array_unique($post['policyOnlyGroups'] ?? [])));
	return pfb_policy_clients_change(static fn(array $clients): array|string => isset($post['seen']) && $post['seen'] !== pfb_policy_seen($clients['policyOnlyGroups'])
		? gettext('Baseline was changed by another save, so nothing was saved. Open it again to edit it.')
		: ['policyOnlyGroups' => $groups] + $clients, 'saved the DNSBL groups for policies only', $coreDir);
}

/** Delete the User, User Group or Group Policy $id, unless another entry uses it: why it was not deleted, NULL when it was. */
function pfb_policy_delete(string $kind, string $id, string $coreDir = PFB_CORE_DIR): ?string {
	[$label, $key] = PFB_POLICY_KINDS[$kind];
	return pfb_policy_clients_change(static function (array $clients) use ($kind, $id, $label, $key): array|string {
		$at = array_search($id, array_column($clients[$kind], $key), TRUE);
		if ($at === FALSE) {
			return sprintf(gettext('The %s does not exist.'), $label);
		}
		$uses = match ($kind) {
			'users'      => array_filter($clients['userGroups'], static fn(array $g): bool => in_array($id, array_column($g['users'], 'user'), TRUE)),
			'userGroups' => array_filter($clients['policies'], static fn(array $p): bool => in_array($id, array_column($p['userGroups'], 'group'), TRUE)),
			default      => [],
		};
		if ($uses !== []) {
			return sprintf(gettext('The %1$s "%2$s" is in use and was not deleted: %3$s'), $label, $clients[$kind][$at]['name'], implode(', ', array_column($uses, 'name')));
		}
		array_splice($clients[$kind], $at, 1);
		return $clients;
	}, "deleted a {$label}", $coreDir)[0] ?? NULL;
}

/** Move the policy $id one row up ($by -1) or down (1), never past the ends: why it was not moved, NULL when it was. */
function pfb_policy_move(string $id, int $by, string $coreDir = PFB_CORE_DIR): ?string {
	return pfb_policy_clients_change(static function (array $clients) use ($id, $by): array|string {
		$at = array_search($id, array_column($clients['policies'], 'id'), TRUE);
		if ($at === FALSE) {
			return pfb_policy_gone('policies');
		}
		if (isset($clients['policies'][$at + $by])) {
			[$clients['policies'][$at], $clients['policies'][$at + $by]] = [$clients['policies'][$at + $by], $clients['policies'][$at]];
		}
		return $clients;
	}, 'changed the order of the Group Policies', $coreDir)[0] ?? NULL;
}

/** Why the DNSBL group or Blacklist category $group cannot be deleted or disabled: the policies that use it. NULL when none does. */
function pfb_policy_dnsbl_group_refusal(string $group): ?string {
	$uses = array_filter(pfb_core_policy_clients_settings()['policies'], static fn(array $p): bool => in_array($group, array_column($p['dnsblGroups'], 'group'), TRUE));
	return $uses === [] ? NULL : sprintf(gettext('The DNSBL group "%1$s" cannot be deleted or disabled while these Group Policies use it: "%2$s".'),
		$group, implode('", "', array_column($uses, 'name')));
}

/** Give the DNSBL group $from its new name where policies name it, in this copy of config.xml: the caller, which renames the group, writes it. */
function pfb_policy_dnsbl_group_renamed(string $from, string $to): void {
	$clients = pfb_core_policy_clients_settings();
	$rename = static fn(array $groups): array => array_map(static fn(string $g): array => ['group' => $g],
		array_values(array_unique(array_map(static fn(array $g): string => $g['group'] === $from ? $to : $g['group'], $groups))));	// $to may be there as a missing group
	$renamed = ['policyOnlyGroups' => $rename($clients['policyOnlyGroups']),
		'policies' => array_map(static fn(array $p): array => ['dnsblGroups' => $rename($p['dnsblGroups'])] + $p, $clients['policies'])] + $clients;
	pfb_policy_clients_put($clients, $renamed);
}

/** Forget that the DNSBL group $group served only policies, in this copy of config.xml: the caller, which deletes the group, writes it. */
function pfb_policy_dnsbl_group_removed(string $group): void {
	$clients = pfb_core_policy_clients_settings();
	pfb_policy_clients_put($clients, ['policyOnlyGroups' => array_values(array_filter($clients['policyOnlyGroups'], static fn(array $g): bool => $g['group'] !== $group))] + $clients);
}

/** Put $wanted in this copy of config.xml when it differs from $now, the stored value. */
function pfb_policy_clients_put(array $now, array $wanted): void {
	$wanted = pfb_core_table_ordered($wanted, pfb_core_policy_clients_fields());
	if ($wanted !== $now) {
		PfbConfig::write('dnsbl/pfb_client_policies', pfb_core_policy_clients_stored($wanted));
	}
}

/**
 * The features a Group Policy switches, each with its settings.
 *
 * @return array<string, array<string, string>> field => setting => what the pages call it
 */
function pfb_policy_features(): array {
	$names = ['fallthrough' => gettext('Fall through'), 'on' => gettext('On'), 'off' => gettext('Off'), 'confusable' => gettext('Confusable names only'),
		'Disable' => gettext('Off'), 'Moderate' => gettext('Moderate'), 'Strict' => gettext('Strict')] + pfb_zta_modes();
	$features = [];
	foreach (pfb_core_policy_content_fields() as $field => [, $kind, $settings]) {
		if ($kind === 'enum' && isset($settings['fallthrough'])) {
			$features[$field] = array_replace($settings, array_intersect_key($names, $settings));
		}
	}
	$features['idnMode']['on'] = gettext('All IDN names');
	return $features;
}

/** What a stored policy decides, in a few words each. @return list<string> */
function pfb_policy_summary(array $policy): array {
	if ($policy['bypassAll']) {
		return [PFB_POLICY_LABELS['bypassAll']];
	}
	$parts = $policy['dnsblGroups'] === [] ? [] : [PFB_POLICY_LABELS['dnsblGroups'] . ': ' . implode(', ', array_column($policy['dnsblGroups'], 'group'))];
	foreach (['permit', 'deny', 'permitRegex'] as $list) {
		if ($policy[$list] !== []) {
			$parts[] = PFB_POLICY_LABELS[$list] . ': ' . count($policy[$list]);
		}
	}
	foreach (pfb_policy_features() as $feature => $settings) {
		if ($policy[$feature] !== 'fallthrough') {
			$parts[] = PFB_POLICY_LABELS[$feature] . ': ' . $settings[$policy[$feature]]
				. ($feature === 'ztaMode' && $policy[$feature] !== 'off' && PfbConfig::read('dns/pfb_zta_interfaces') === '' ? ' ' . gettext('(no protected interface is selected)') : '');
		}
	}
	if ($policy['ztaExempt'] !== '') { // the policy applies without it too, so pfb_policy_missing() does not name it
		$parts[] = PFB_POLICY_LABELS['ztaExempt'] . ': ' . (in_array($policy['ztaExempt'], pfb_policy_alias_names(), TRUE) ? $policy['ztaExempt']
			: sprintf(gettext('%s (does not exist)'), $policy['ztaExempt']));
	}
	if ($policy['ztaShared']) {
		$parts[] = PFB_POLICY_LABELS['ztaShared'] . ': ' . gettext('On');
	}
	return $parts;
}

/** The firewall aliases a User Group, or Zero Trust, can point at: Host and Network ones that are not pfBlockerNG's own. @return list<string> */
function pfb_policy_alias_names(): array {
	$aliases = array_filter((array) config_get_path('aliases/alias', []), static fn(mixed $a): bool => is_array($a) && in_array($a['type'] ?? '', ['host', 'network'], TRUE)
		&& ($a['name'] ?? '') !== '' && !str_starts_with((string) $a['name'], 'pfB_'));
	return array_map('strval', array_values(array_column($aliases, 'name')));
}

/** How many addresses and networks each alias a User Group can point at has now, NULL when they cannot be read. @return array<string, int|null> */
function pfb_policy_alias_sizes(): array {
	$members = pfb_core_client_policy_aliases();
	return $members === NULL ? array_fill_keys(pfb_policy_alias_names(), NULL) : array_map('count', (array) $members);
}

/** The DNS over HTTPS servers Core can block: the hosts of its list. @return list<string> */
function pfb_policy_doh_servers(string $coreDir = PFB_CORE_DIR): array {
	preg_match_all('/^local-zone: "([^"]+)"/m', (string) @file_get_contents("{$coreDir}/share/pfb_dnsbl.doh.conf"), $hosts);
	return $hosts[1];
}

/**
 * What an enabled or disabled policy points at that is not there, so that it does not apply: aliases, its Schedule and DNSBL groups.
 *
 * @param array<string, mixed> $clients the stored Users, User Groups and Group Policies
 * @param list<string> $aliases pfb_policy_alias_names()
 * @param array<string, bool> $groups pfb_policy_dnsbl_groups()
 * @return list<string>
 */
function pfb_policy_missing(array $policy, array $clients, array $aliases, array $groups): array {
	$missing = [];
	foreach ($clients['userGroups'] as $group) {
		if (in_array($group['id'], array_column($policy['userGroups'], 'group'), TRUE)) {
			foreach (array_column($group['aliases'], 'alias') as $alias) {
				if (!in_array($alias, $aliases, TRUE)) {
					$missing[] = sprintf(gettext('the alias "%1$s" of the User Group "%2$s" does not exist'), $alias, $group['name']);
				}
			}
		}
	}
	if ($policy['schedule'] !== '' && !isset(((array) pfb_core_client_policy_schedules())[$policy['schedule']])) {
		$missing[] = sprintf(gettext('the Schedule "%s" does not exist'), $policy['schedule']);
	}
	foreach (array_column($policy['dnsblGroups'], 'group') as $name) {
		if (empty($groups[$name])) {
			$missing[] = sprintf(gettext('the DNSBL group "%s" does not exist or is disabled'), $name);
		}
	}
	return $missing;
}

/** The tab rows of DNS > User Groups and DNS > Group Policies. */
function pfb_policy_display_tabs(string $active): void {
	$tab_array	= array();
	$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_general.php');
	$tab_array[]	= array(gettext('IP'),		FALSE,	'/pfblockerng/pfblockerng_ip.php');
	$tab_array[]	= array(gettext('DNS'),		TRUE,	'/pfblockerng/pfblockerng_dns_general.php');
	$tab_array[]	= array(gettext('Update'),	FALSE,	'/pfblockerng/pfblockerng_update.php');
	$tab_array[]	= array(gettext('Reports'),	FALSE,	'/pfblockerng/pfblockerng_alerts.php' . pfb_alerts_default_page());
	$tab_array[]	= array(gettext('Feeds'),	FALSE,	'/pfblockerng/pfblockerng_feeds.php');
	$tab_array[]	= array(gettext('Logs'),	FALSE,	'/pfblockerng/pfblockerng_log.php');
	$tab_array[]	= array(gettext('Diagnostics'),	FALSE,	'/pfblockerng/pfblockerng_diagnostics.php');
	$tab_array[]	= array(gettext('Sync'),	FALSE,	'/pfblockerng/pfblockerng_sync.php');
	pfb_software_add_tab($tab_array);
	display_top_tabs($tab_array, TRUE);

	$tab_array	= array();
	$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
	$tab_array[]	= array(gettext('Status'),	FALSE,	'/pfblockerng/pfblockerng_dns_status.php');
	$tab_array[]	= array(gettext('DNSBL'),	FALSE,	'/pfblockerng/pfblockerng_dnsbl.php');
	$tab_array[]	= array(gettext('DNSBL Groups'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=dnsbl');
	$tab_array[]	= array(gettext('DNSBL Category'),	FALSE,	'/pfblockerng/pfblockerng_blacklist.php');
	$tab_array[]	= array(gettext('DNSBL SafeSearch'),	FALSE,	'/pfblockerng/pfblockerng_safesearch.php');
	$tab_array[]	= array(gettext('User Groups'),	$active === 'groups',	PFB_USER_GROUPS_PAGE);
	$tab_array[]	= array(gettext('Group Policies'),	$active === 'policies',	PFB_GROUP_POLICIES_PAGE);
	display_top_tabs($tab_array, TRUE);
	pfb_print_pending_changes_box();
}

/**
 * The buttons of one row: Edit, which opens $page with ?act=$act&id=$id, the $more given, and Delete, which posts `delete` (a kind of
 * PFB_POLICY_KINDS) and `id`.
 */
function pfb_policy_row_buttons(string $page, string $act, string $kind, string $id, string $name, string $more = ''): string {
	$edit = htmlspecialchars("{$page}?act={$act}&id=" . urlencode($id));
	$label = static fn(string $format): string => htmlspecialchars(sprintf($format, $name));
	return "<form action=\"{$page}\" method=\"post\"><input type=\"hidden\" name=\"id\" value=\"" . htmlspecialchars($id) . "\" />{$more}"
		. "<a class=\"btn btn-xs btn-info\" href=\"{$edit}\" aria-label=\"" . $label(gettext('Edit %s')) . '"><i class="fa-solid fa-pencil icon-embed-btn" aria-hidden="true"></i>' . gettext('Edit') . '</a> '
		. "<button type=\"submit\" name=\"delete\" value=\"{$kind}\" class=\"btn btn-xs btn-danger\" aria-label=\"" . $label(gettext('Delete %s')) . '"><i class="fa-solid fa-trash-can icon-embed-btn no-confirm" aria-hidden="true"></i>' . gettext('Delete') . '</button></form>';
}

/** Where a page goes once it stored a change, with what it did. */
function pfb_policy_done_url(string $page, string $said): string {
	return "{$page}?savemsg=" . urlencode("{$said} " . gettext('It applies with the next Update.'));
}

/** The names of the Group Policies, by ID. @return array<string, string> */
function pfb_policy_names(): array {
	static $names = [];
	return $names[pfb_core_table_text('dnsbl/pfb_client_policies')] ??= array_column(pfb_core_policy_clients_settings()['policies'], 'name', 'id');
}

/**
 * What a row of the Alerts and Reports pages says of the Group Policy that decided it (issue #1617); '' for Baseline's, which names none.
 *
 * @param list<string> $said the row's columns on it: the policy's ID and, of a DNS reply, what it did and by which rule
 */
function pfb_policy_log_note(array $said): string {
	if (!is_string($said[0] ?? NULL) || $said[0] === '') {
		return '';
	}
	$name = pfb_policy_names()[$said[0]] ?? NULL;
	$policy = htmlspecialchars($name ?? $said[0]);
	if ($name !== NULL) {
		$policy = '<a href="' . PFB_GROUP_POLICIES_PAGE . '?act=policy&amp;id=' . rawurlencode($said[0]) . "\">{$policy}</a>";
	}
	$did = ['permit' => gettext('Permitted'), 'safesearch' => gettext('SafeSearch'), 'noaaaa' => gettext('No AAAA'), 'bypass' => gettext('Bypass All')][$said[1] ?? ''] ?? '';
	$title = $did === '' || ($said[2] ?? '') === '' ? '' : ' title="' . htmlspecialchars("{$did}: {$said[2]}") . '"';
	return "<br /><small{$title}>" . gettext('Policy') . ": {$policy}" . ($did === '' ? '' : " ({$did})") . '</small>';
}
