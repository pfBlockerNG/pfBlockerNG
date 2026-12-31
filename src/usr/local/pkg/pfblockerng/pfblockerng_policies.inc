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

/** What the description of a configuration write calls each kind of entry, and the field that identifies one. */
const PFB_POLICY_KINDS = ['users' => ['User', 'name'], 'userGroups' => ['User Group', 'id'], 'policies' => ['Group Policy', 'id']];

/** What the pages call the fields of policy/clients. @return array<string, string> */
function pfb_policy_labels(): array {
	return [
		'name'                  => pfb_text('policy.name.label'),
		'identifiers'           => pfb_text('policy.identifiers.label'),
		'users'                 => pfb_text('policy.users.label'),
		'networks'              => pfb_text('policy.networks.label'),
		'aliases'               => pfb_text('policy.aliases.label'),
		'userGroups'            => pfb_text('policy.user_groups.label'),
		'schedule'              => pfb_text('policy.schedule.label'),
		'enabled'               => pfb_text('policy.enabled.label'),
		'bypassAll'             => pfb_text('policy.bypass_all.label'),
		'dnsblGroups'           => pfb_text('policy.dnsbl_groups.label'),
		'tldWildcard'           => pfb_text('policy.tld_wildcard.label'),
		'tldExclusions'         => pfb_text('policy.tld_exclusions.label'),
		'tldAllow'              => pfb_text('policy.tld_allow.label'),
		'tldAllowList'          => pfb_text('policy.tld_allow_list.label'),
		'top1m'                 => pfb_text('policy.top1m.label'),
		'top1mCount'            => pfb_text('policy.top1m_count.label'),
		'top1mInclusions'       => pfb_text('policy.top1m_inclusions.label'),
		'idnMode'               => pfb_text('policy.idn_mode.label'),
		'idnBlockMalicious'     => pfb_text('policy.idn_block_malicious.label'),
		'idnEscalateSuspicious' => pfb_text('policy.idn_escalate_suspicious.label'),
		'cnameValidation'       => pfb_text('policy.cname_validation.label'),
		'noAaaa'                => pfb_text('policy.no_aaaa.label'),
		'safeSearch'            => pfb_text('policy.safe_search.label'),
		'safeSearchYoutube'     => pfb_text('policy.safe_search_youtube.label'),
		'safeSearchDoh'         => pfb_text('policy.safe_search_doh.label'),
		'safeSearchDohList'     => pfb_text('policy.safe_search_doh_list.label'),
		'blockResponse'         => pfb_text('dnsbl.block_response.label'),
		'logBlocks'             => pfb_text('dnsbl.block_log.label'),
		'ztaMode'               => pfb_text('policy.zta_mode.label'),
		'ztaExempt'             => pfb_text('policy.zta_exempt.label'),
	];
}

/** The lists of a policy that are typed one entry per line. */
const PFB_POLICY_TEXT_LISTS = ['tldExclusions', 'tldAllowList', 'top1mInclusions'];

/** What to tell the administrator when the stored Users, User Groups and Group Policies cannot be read; NULL when they can, or none are stored. */
function pfb_policy_clients_fault(): ?string {
	return array_filter(pfb_core_policy_clients_settings()) === [] && pfb_core_table_text('dnsbl/pfb_client_policies') !== ''
		? pfb_text('policy.clients.error.unreadable') : NULL;
}

/**
 * Store what $change makes of the Users, User Groups and Group Policies, once Core accepts it. Core is told, and
 * the next Update applies it.
 *
 * @param callable(array<string, list<array<string, mixed>>>): (array<string, list<array<string, mixed>>>|array{gone: string}|string) $change the stored ones => the new ones, or why not
 * @param string $coreDir the package's Core folder (a test points it at a stand-in)
 * @return array<string> why nothing was stored, under `gone` when pfb_policy_put() says so; none when it was, or when nothing changed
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
	if (isset($wanted['gone'])) {
		return $wanted;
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
		return [pfb_text('common.error.not_written')];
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
		return [pfb_text('policy.check.error.program')];
	}
	$groups = array_map(static fn(array $g): array => ['name' => $g['name'], 'action' => $g['action']], pfb_core_shared_feeds('feeds/dnsbl', 'pfb_core_interface_addresses')['groups']);
	$files = [];
	foreach ([$now, $wanted] as $clients) {
		$file = tmpfile();
		$json = json_encode(['feeds/dnsbl' => ['groups' => array_values($groups)], 'policy/clients' => $clients], JSON_UNESCAPED_UNICODE);
		if ($file === FALSE || $json === FALSE || fwrite($file, $json) !== strlen($json)) {
			return [pfb_text('policy.check.error.temporary_file')];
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
		return [pfb_text('policy.check.error.status', ['status' => $status])];
	}
	return array_map(static fn(array $f): string => pfb_policy_error_text($f, $wanted), $refused);
}

/**
 * The field error $fault of Core with the page's names for the entry and the field of $clients it is about, and the value there.
 *
 * @param array{field: string, message: string, code?: string, params?: array<string, mixed>} $fault
 */
function pfb_policy_error_text(array $fault, array $clients): string {
	[$field, $message] = [$fault['field'], pfb_core_reason_text($fault)];
	$labels = pfb_policy_labels();
	if (str_starts_with($field, 'policy/clients.policyOnlyGroups[')) {
		return pfb_text('policy.refused.baseline', ['field' => $labels['dnsblGroups'], 'reason' => $message]);
	}
	if (preg_match('/^policy\/clients\.(users|userGroups|policies)\[(\d+)\]\.(\w+)(?:\[(\d+)\]\.(\w+))?$/D', $field, $m) !== 1 || !isset($clients[$m[1]][$m[2]])) {
		return "{$field}: {$message}";
	}
	$entry = $clients[$m[1]][$m[2]];
	$label = $labels[$m[3]] ?? $m[3];
	if (isset($m[5])) {
		$value = $entry[$m[3]][$m[4]][$m[5]] ?? '';
		$label = pfb_text('policy.refused.field_value', ['field' => $label, 'value' => $m[3] === 'userGroups' ? array_column($clients['userGroups'], 'name', 'id')[$value] ?? $value : $value]);
	}
	return match ($m[1]) {
		'users'      => pfb_text('policy.refused.user', ['name' => $entry['name'], 'field' => $label, 'reason' => $message]),
		'userGroups' => pfb_text('policy.refused.user_group', ['name' => $entry['name'], 'field' => $label, 'reason' => $message]),
		'policies'   => pfb_text('policy.refused.policy', ['name' => $entry['name'], 'field' => $label, 'reason' => $message]),
	};
}

/** The DNSBL groups a policy can name, and whether each is on. @return array<string, bool> */
function pfb_policy_dnsbl_groups(): array {
	return array_map(static fn(string $action): bool => $action === 'unbound',
		array_column(pfb_core_shared_feeds('feeds/dnsbl', 'pfb_core_interface_addresses')['groups'], 'action', 'name'));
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
		$errors[] = pfb_text('policy.name.error');
	}
	if (preg_match('/[<>"]/', $entry['description']) === 1) {
		$errors[] = pfb_text('policy.description.error');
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
 * a new one. A text says why not: another save changed it since or, under `gone`, removed it.
 *
 * @param list<array<string, mixed>> $entries
 * @return list<array<string, mixed>>|array{gone: string}|string
 */
function pfb_policy_put(array $entries, string $kind, array $post, array $entry): array|string {
	$loaded = $post['loaded'] ?? '';
	$at = $loaded === '' ? count($entries) : array_search($loaded, array_column($entries, PFB_POLICY_KINDS[$kind][1]), TRUE);
	if ($at === FALSE) {
		return ['gone' => pfb_policy_gone_form($kind)];
	}
	if ($loaded !== '' && isset($post['seen']) && $post['seen'] !== pfb_policy_seen($entries[$at])) {
		return match ($kind) {
			'users'      => pfb_text('policy.error.changed.user'),
			'userGroups' => pfb_text('policy.error.changed.user_group'),
			'policies'   => pfb_text('policy.error.changed.policy'),
		};
	}
	$entries[$at] = $entry;
	return $entries;
}

/** The reason when the entry of $kind does not exist. */
function pfb_policy_not_found(string $kind): string {
	return match ($kind) {
		'users'      => pfb_text('policy.error.missing.user'),
		'userGroups' => pfb_text('policy.error.missing.user_group'),
		'policies'   => pfb_text('policy.error.missing.policy'),
	};
}

/** The reason when the entry a form was opened on is no longer there. A User is known by its name, so a renamed one is gone too. */
function pfb_policy_gone(string $kind): string {
	return match ($kind) {
		'users'      => pfb_text('policy.error.gone.user'),
		'userGroups' => pfb_text('policy.error.gone.user_group'),
		'policies'   => pfb_text('policy.error.gone.policy'),
	};
}

/** The refusal of a form whose entry is no longer there: pfb_policy_form_loaded() makes the next save do what it says. */
function pfb_policy_gone_form(string $kind): string {
	return pfb_policy_gone($kind) . ' ' . match ($kind) {
		'users'      => pfb_text('policy.error.gone.user.save_again'),
		'userGroups' => pfb_text('policy.error.gone.user_group.save_again'),
		'policies'   => pfb_text('policy.error.gone.policy.save_again'),
	};
}

/**
 * The entry that a refused form is shown for: the one it was opened on, or '' (a new one) once that is gone.
 *
 * @param array<mixed> $post
 * @param array<string> $errors why it was refused
 */
function pfb_policy_form_loaded(array $post, array $errors): string {
	return is_string($post['loaded'] ?? NULL) && !isset($errors['gone']) ? $post['loaded'] : '';
}

/**
 * An address, a network or, with $mac, a MAC address as Core spells it; or why it is none.
 *
 * @param string $label the name of the field and $line the number of the line, for the refusal
 * @return array{0: ?string, 1: string}
 */
function pfb_policy_identifier(string $text, bool $mac, string $label, int $line): array {
	if (preg_match('/^[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}$/Di', $text) === 1) {
		return $mac ? [strtolower(str_replace('-', ':', $text)), ''] : [NULL, pfb_text('policy.address.error.mac', ['field' => $label, 'line' => $line, 'value' => $text])];
	}
	[$address, $bits] = explode('/', $text, 2) + [1 => NULL];
	$packed = str_contains($address, '%') ? FALSE : @inet_pton($address);
	if ($packed === FALSE || ($bits !== NULL && (!ctype_digit($bits) || (int) $bits > strlen($packed) * 8))) {
		return [NULL, $mac ? pfb_text('policy.address.error.with_mac', ['field' => $label, 'line' => $line, 'value' => $text])
			: pfb_text('policy.address.error.without_mac', ['field' => $label, 'line' => $line, 'value' => $text])];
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
		return [NULL, pfb_text('policy.address.error.network', ['field' => $label, 'line' => $line, 'value' => $text,
			'network' => inet_ntop($network) . "/{$bits}", 'address' => $address])];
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
		[$value, $why] = pfb_policy_identifier($line, $mac, $label, $n);
		if ($value === NULL) {
			$errors[] = $why;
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
	$label = pfb_policy_labels()[$list];
	foreach (pfb_policy_lines($text) as $n => $line) {
		$value = strtolower(pfb_idn_to_ascii_wildcard(trim($line, '.')));
		if (preg_match('/^[a-z0-9_.-]+$/D', $value) !== 1 || !$valid($value)) {
			$errors[] = pfb_text('policy.error.line.entry', ['field' => $label, 'line' => $n, 'value' => $line]);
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
 * @return array<string> why it was not stored, under `gone` when its entry was removed; none when it was
 */
function pfb_policy_user_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post)) {
		return [pfb_text('policy.error.invalid')];
	}
	$loaded = $post['loaded'] ?? '';
	[$user, $errors] = pfb_policy_posted_names($post);
	[$user['identifiers'], $wrong] = pfb_policy_identifiers_parse($post['identifiers'] ?? '', 'identifier', pfb_policy_labels()['identifiers'], TRUE);
	if (($errors = array_merge($errors, $wrong)) !== []) {
		return $errors;
	}
	return pfb_policy_clients_change(static function (array $clients) use ($post, $loaded, $user): array|string {
		$users = pfb_policy_put($clients['users'], 'users', $post, $user);
		if (is_string($users) || isset($users['gone'])) {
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
 * @return array<string> why it was not stored, under `gone` when its entry was removed; none when it was
 */
function pfb_policy_user_group_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post, ['users', 'aliases'])) {
		return [pfb_text('policy.error.invalid')];
	}
	$loaded = $post['loaded'] ?? '';
	[$names, $errors] = pfb_policy_posted_names($post);
	[$networks, $wrong] = pfb_policy_identifiers_parse($post['networks'] ?? '', 'network', pfb_policy_labels()['networks'], FALSE);
	$errors = array_merge($errors, $wrong);
	$aliases = array_values(array_unique($post['aliases'] ?? []));
	$stored = array_column(pfb_core_policy_clients_settings()['userGroups'], 'aliases', 'id')[$loaded] ?? [];
	$members = pfb_core_client_policy_aliases();
	foreach (array_diff($aliases, array_column($stored, 'alias')) as $alias) {
		if (!in_array($alias, pfb_policy_alias_names(), TRUE)) {
			$errors[] = pfb_text('policy.alias.error.missing', ['alias' => $alias]);
		} elseif (!isset($members->{$alias})) {
			$errors[] = pfb_text('policy.alias.error.unreadable', ['alias' => $alias]);
		} elseif (!isset($post['confirm_empty']) && $members->{$alias} === []) {
			$errors[] = pfb_text('policy.alias.error.empty', ['alias' => $alias]);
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
		return is_string($groups) || isset($groups['gone']) ? $groups : ['userGroups' => $groups] + $clients;
	}, "saved User Group {$group['name']}", $coreDir);
}

/**
 * The content of a posted policy, and what is wrong with it. A DNS over HTTPS server that $stored does not have is one of $servers.
 *
 * @param array<string, mixed> $post
 * @param array<string, mixed> $stored the policy as it is stored; [] for a new one
 * @param list<string> $servers pfb_policy_doh_servers()
 * @return array{0: array<string, mixed>, 1: list<string>}
 */
function pfb_policy_content_parse(array $post, array $stored, array $servers): array {
	$content = ['dnsblGroups' => array_map(static fn(string $v): array => ['group' => $v], array_values(array_unique($post['dnsblGroups'] ?? [])))];
	$errors = [];
	$labels = pfb_policy_labels();
	foreach (pfb_core_policy_content_fields() as $field => $spec) {
		[$kind, $arg] = [$spec[1] ?? '', $spec[2] ?? NULL];
		$label = $labels[$field];
		$value = $post[$field] ?? '';
		if (in_array($field, PFB_POLICY_TEXT_LISTS, TRUE)) {
			[$content[$field], $wrong] = pfb_policy_list_parse($field, $value);
			$errors = array_merge($errors, $wrong);
		} elseif ($field === 'safeSearchDohList') {
			$hosts = array_values(array_unique($post[$field] ?? []));
			$content[$field] = array_map(static fn(string $v): array => ['host' => $v], $hosts);
			foreach (array_diff($hosts, $servers, array_column($stored[$field] ?? [], 'host')) as $host) {
				$errors[] = pfb_text('policy.safe_search_doh_list.error', ['field' => $label, 'server' => $host]);
			}
		} elseif ($kind === 'toggle') {
			$content[$field] = $value !== '';
		} elseif ($kind === 'range') {
			$content[$field] = (int) $value;
			if (!ctype_digit($value) || $content[$field] < $arg[0] || $content[$field] > $arg[1]) {
				$errors[] = pfb_text('policy.error.range', ['field' => $label, 'min' => $arg[0], 'max' => $arg[1]]);
			}
		} elseif ($field === 'ztaExempt') {
			$content[$field] = $value;
			if ($value !== '' && $value !== ($stored[$field] ?? '') && !in_array($value, pfb_policy_alias_names(), TRUE)) {
				$errors[] = pfb_text('policy.alias.error.missing', ['alias' => $value]);
			}
		} else {
			$content[$field] = $value;
			if (!array_key_exists($value, $arg)) {
				$errors[] = pfb_text('policy.error.option', ['field' => $label]);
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
 * @return array<string> why it was not stored, under `gone` when its entry was removed; none when it was
 */
function pfb_policy_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post, ['userGroups', 'dnsblGroups', 'safeSearchDohList'])) {
		return [pfb_text('policy.error.invalid')];
	}
	$loaded = $post['loaded'] ?? '';
	$stored = array_column(pfb_core_policy_clients_settings()['policies'], NULL, 'id')[$loaded] ?? [];
	[$names, $errors] = pfb_policy_posted_names($post);
	[$content, $wrong] = pfb_policy_content_parse($post, $stored, pfb_policy_doh_servers($coreDir));
	$errors = array_merge($errors, $wrong);
	$schedule = $post['schedule'] ?? '';
	if ($schedule !== '' && $schedule !== ($stored['schedule'] ?? '') && !isset(((array) pfb_core_client_policy_schedules())[$schedule])) {
		$errors[] = pfb_text('policy.missing.schedule', ['schedule' => $schedule]);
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
		return is_string($policies) || isset($policies['gone']) ? $policies : ['policies' => $policies] + $clients;
	}, "saved Group Policy {$policy['name']}", $coreDir);
}

/**
 * Whether the user has layers (issue #6300): a Group Policy, on or off, or a DNSBL group that Baseline leaves out, which the last policy left
 * behind. Without them an enabled group applies to every client, and no page names Baseline.
 */
function pfb_policy_layers(): bool {
	$clients = pfb_core_policy_clients_settings();
	return $clients['policies'] !== [] || $clients['policyOnlyGroups'] !== [];
}

/**
 * The DNSBL groups, on or off, by whether Baseline uses them.
 *
 * @param array<string, mixed> $clients the stored Users, User Groups and Group Policies
 * @return array{used: list<string>, unused: list<string>}
 */
function pfb_policy_baseline_groups(array $clients): array {
	$names = array_map('strval', array_keys(pfb_policy_dnsbl_groups()));
	$left = array_column($clients['policyOnlyGroups'], 'group');
	return ['used' => array_values(array_diff($names, $left)), 'unused' => array_values(array_intersect($names, $left))];
}

/** The DNSBL groups that are on but that neither Baseline nor a Group Policy that is on uses. @return list<string> */
function pfb_policy_unused_dnsbl_groups(): array {
	$clients = pfb_core_policy_clients_settings();
	if ($clients['policyOnlyGroups'] === []) {
		return [];
	}
	$policies = array_filter($clients['policies'], static fn(array $p): bool => $p['enabled']);
	$on = array_keys(array_filter(pfb_policy_dnsbl_groups()));
	return array_values(array_diff(array_intersect(array_column($clients['policyOnlyGroups'], 'group'), $on), array_column(array_merge(...array_column($policies, 'dnsblGroups')), 'group')));
}

/**
 * Store which DNSBL groups Baseline uses. What is stored are the others, so that a new group is used without a save.
 *
 * @param array<mixed> $post `dnsblGroups`, the names of the groups it uses, and `seen`, pfb_policy_seen() of the pfb_policy_baseline_groups()
 *  the form was opened on
 * @return list<string> why it was not stored; none when it was
 */
function pfb_policy_baseline_save(array $post, string $coreDir = PFB_CORE_DIR): array {
	if (!pfb_policy_post_valid($post, ['dnsblGroups'])) {
		return [pfb_text('policy.error.invalid')];
	}
	return pfb_policy_clients_change(static function (array $clients) use ($post): array|string {
		$groups = pfb_policy_baseline_groups($clients);
		if (isset($post['seen']) && $post['seen'] !== pfb_policy_seen($groups)) {
			return pfb_text('policy.baseline.error.changed');
		}
		$names = [...$groups['used'], ...$groups['unused']];
		$selected = $post['dnsblGroups'] ?? [];
		if (array_diff($selected, $names) !== []) {
			return pfb_text('policy.error.invalid');
		}
		return ['policyOnlyGroups' => array_map(static fn(string $g): array => ['group' => $g], array_values(array_diff($names, $selected)))] + $clients;
	}, 'saved the DNSBL groups of Baseline', $coreDir);
}

/** Delete the User, User Group or Group Policy $id, unless another entry uses it: why it was not deleted, NULL when it was. */
function pfb_policy_delete(string $kind, string $id, string $coreDir = PFB_CORE_DIR): ?string {
	[$label, $key] = PFB_POLICY_KINDS[$kind];
	return pfb_policy_clients_change(static function (array $clients) use ($kind, $id, $key): array|string {
		$at = array_search($id, array_column($clients[$kind], $key), TRUE);
		if ($at === FALSE) {
			return pfb_policy_not_found($kind);
		}
		$uses = match ($kind) {
			'users'      => array_filter($clients['userGroups'], static fn(array $g): bool => in_array($id, array_column($g['users'], 'user'), TRUE)),
			'userGroups' => array_filter($clients['policies'], static fn(array $p): bool => in_array($id, array_column($p['userGroups'], 'group'), TRUE)),
			default      => [],
		};
		if ($uses !== []) {
			[$name, $names] = [$clients[$kind][$at]['name'], implode(', ', array_column($uses, 'name'))];
			return $kind === 'users' ? pfb_text('policy.error.in_use.user', ['name' => $name, 'uses' => $names]) : pfb_text('policy.error.in_use.user_group', ['name' => $name, 'uses' => $names]);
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
	return $uses === [] ? NULL : pfb_text('group.error.in_policy',
		['group' => $group, 'policies' => implode('", "', array_column($uses, 'name'))]);
}

/** Give the DNSBL group $from its new name where policies name it, in this copy of config.xml: the caller, which renames the group, writes it. */
function pfb_policy_dnsbl_group_renamed(string $from, string $to): void {
	pfb_policy_clients_put(pfb_core_policy_clients_settings(), pfb_policy_clients_renamed($from, $to));
}

/** The stored settings of the Group Policies with $to for the DNSBL group $from. @return array<string, mixed> */
function pfb_policy_clients_renamed(string $from, string $to): array {
	$clients = pfb_core_policy_clients_settings();
	$rename = static fn(array $groups): array => array_map(static fn(string $g): array => ['group' => $g],
		array_values(array_unique(array_map(static fn(array $g): string => $g['group'] === $from ? $to : $g['group'], $groups))));	// $to may be there as a missing group
	return ['policyOnlyGroups' => $rename($clients['policyOnlyGroups']),
		'policies' => array_map(static fn(array $p): array => ['dnsblGroups' => $rename($p['dnsblGroups'])] + $p, $clients['policies'])] + $clients;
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
	$names = ['fallthrough' => pfb_text('policy.feature.fallthrough'), 'on' => pfb_text('common.on'), 'off' => pfb_text('common.off'), 'confusable' => pfb_text('policy.idn_mode.confusable'),
		'Disable' => pfb_text('common.off'), 'Moderate' => pfb_text('safesearch.youtube.moderate'), 'Strict' => pfb_text('safesearch.youtube.strict')] + pfb_zta_modes();
	$features = [];
	foreach (pfb_core_policy_content_fields() as $field => [, $kind, $settings]) {
		if ($kind === 'enum' && isset($settings['fallthrough'])) {
			$features[$field] = array_replace($settings, array_intersect_key($names, $settings));
		}
	}
	$features['idnMode']['on'] = pfb_text('policy.idn_mode.all');
	$features['tldWildcard']['fallthrough'] = pfb_text('policy.tld_wildcard.baseline');	// Core takes Baseline's, not the next policy's
	return $features;
}

/** What a stored policy decides, in a few words each. @return list<string> */
function pfb_policy_summary(array $policy): array {
	$labels = pfb_policy_labels();
	if ($policy['bypassAll']) {
		return [$labels['bypassAll']];
	}
	$parts = $policy['dnsblGroups'] === [] ? [] : [pfb_text('policy.summary', ['setting' => $labels['dnsblGroups'], 'value' => implode(', ', array_column($policy['dnsblGroups'], 'group'))])];
	foreach (pfb_policy_features() as $feature => $settings) {
		if ($policy[$feature] !== 'fallthrough') {
			$parts[] = $feature === 'ztaMode' && $policy[$feature] !== 'off' && PfbConfig::read('dns/pfb_zta_interfaces') === ''
				? pfb_text('policy.summary.no_interface', ['setting' => $labels[$feature], 'value' => $settings[$policy[$feature]]])
				: pfb_text('policy.summary', ['setting' => $labels[$feature], 'value' => $settings[$policy[$feature]]]);
		}
	}
	if ($policy['ztaExempt'] !== '') { // the policy applies without it too, so pfb_policy_missing() does not name it
		$parts[] = pfb_text('policy.summary', ['setting' => $labels['ztaExempt'], 'value' => in_array($policy['ztaExempt'], pfb_policy_alias_names(), TRUE) ? $policy['ztaExempt']
			: pfb_text('policy.choice.missing', ['name' => $policy['ztaExempt']])]);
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
 * What an enabled or disabled policy points at that is not there, so that it does not apply: aliases, its Schedule and DNSBL groups. A sentence for each.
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
					$missing[] = pfb_text('policy.missing.alias', ['alias' => $alias, 'group' => $group['name']]);
				}
			}
		}
	}
	if ($policy['schedule'] !== '' && !isset(((array) pfb_core_client_policy_schedules())[$policy['schedule']])) {
		$missing[] = pfb_text('policy.missing.schedule', ['schedule' => $policy['schedule']]);
	}
	foreach (array_column($policy['dnsblGroups'], 'group') as $name) {
		if (empty($groups[$name])) {
			$missing[] = pfb_text('policy.missing.dnsbl_group', ['group' => $name]);
		}
	}
	return $missing;
}

/** The tab rows of DNS > User Groups and DNS > Group Policies, with $active (`user_groups` or `policies`) selected. */
function pfb_policy_display_tabs(string $active): void {
	pfb_display_dns_tabs($active);
	pfb_print_pending_changes_box();
}

/**
 * One action of a row, as an icon: a link when $does is an href, else a button that posts $does. $title is its tooltip and its accessible
 * name. Both are HTML already. Without a title, the row lacks the action and keeps the gap, so that each action has the same place in every row.
 */
function pfb_policy_row_icon(string $icon = '', string $title = '', string $does = ''): string {
	// the font weight that the solid icons need, and margins that leave the row as high as its text
	$size = 'style="display:inline-block;width:30px;height:30px;margin:-5px 0;padding:0;font-size:18px;font-weight:900;line-height:28px;text-decoration:none;vertical-align:middle"';
	if ($title === '') {
		return "<span {$size} aria-hidden=\"true\"></span>";
	}
	$attributes = "{$does} class=\"btn btn-link fa-solid {$icon}\" {$size} title=\"{$title}\" aria-label=\"{$title}\"";
	return str_starts_with($does, 'href=') ? "<a {$attributes}></a>" : "<button type=\"submit\" {$attributes}></button>";
}

/**
 * The actions of one row: $moves, Edit, which opens $page with ?act=$act&id=$id, and Delete, which posts `delete` (a kind of
 * PFB_POLICY_KINDS) and `id`. pfSense's own script asks before a button with a trash icon posts.
 */
function pfb_policy_row_buttons(string $page, string $act, string $kind, string $id, string $name, string $moves = ''): string {
	$edit = htmlspecialchars("{$page}?act={$act}&id=" . urlencode($id));
	return "<form class=\"text-nowrap\" action=\"{$page}\" method=\"post\"><input type=\"hidden\" name=\"id\" value=\"" . htmlspecialchars($id) . "\" />{$moves}"
		. pfb_policy_row_icon('fa-pencil', pfb_text_html('policy.edit.aria', ['name' => $name]), "href=\"{$edit}\"")
		. pfb_policy_row_icon('fa-trash-can', pfb_text_html('policy.delete.aria', ['name' => $name]), "name=\"delete\" value=\"{$kind}\"") . '</form>';
}

/** Where a page goes once it stored a change, with what it did. */
function pfb_policy_done_url(string $page, string $said): string {
	return "{$page}?savemsg=" . urlencode("{$said} " . pfb_text('policy.saved.next_update'));
}

/** The names of the Group Policies, by ID. @return array<string, string> */
function pfb_policy_names(): array {
	static $names = [];
	return $names[pfb_core_table_text('dnsbl/pfb_client_policies')] ??= array_column(pfb_core_policy_clients_settings()['policies'], 'name', 'id');
}

/** The names of the Group Policies that can use a DNSBL group, by ID: with Bypass All a policy holds nothing else that decides. @return array<string, string> */
function pfb_policy_group_takers(): array {
	static $names = [];
	return $names[pfb_core_table_text('dnsbl/pfb_client_policies')] ??= array_column(array_filter(pfb_core_policy_clients_settings()['policies'], static fn(array $p): bool => !$p['bypassAll']), 'name', 'id');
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
	$did = match ($said[1] ?? '') {
		'permit'	=> pfb_text('reports.policy.permitted'),
		'unlock'	=> pfb_text('reports.policy.unlocked'),
		'safesearch'	=> pfb_text('reports.policy.safesearch'),
		'noaaaa'	=> pfb_text('reports.policy.no_aaaa'),
		'bypass'	=> pfb_text('reports.policy.bypass'),
		default		=> '',
	};
	$title = $did === '' || ($said[2] ?? '') === '' ? '' : ' title="' . htmlspecialchars("{$did}: {$said[2]}") . '"';
	return "<br /><small{$title}>" . pfb_text_html('reports.policy', [], ['policy' => $policy]) . ($did === '' ? '' : ' (' . htmlspecialchars($did) . ')') . '</small>';
}

/**
 * What a DNS Reply row says of the block that an allow outranked (issue #6189); '' for a row without one.
 *
 * @param list<string> $said the row's columns after the listener's: the policy's ID, what allowed the name (permit or unlock) and by which
 *                           rule, then the feed, the group and the entry of the block
 */
function pfb_allowed_log_note(array $said): string {
	if (count($said) < 6) {
		return '';
	}
	[, $did, $rule, $feed, $group, $entry] = $said;
	$allowed = $did === 'unlock' ? pfb_text('reports.policy.unlock_of', ['rule' => $rule]) : pfb_text('reports.policy.permitted_by', ['rule' => $rule]);
	$blocked = pfb_text('reports.policy.otherwise', ['feed' => $feed === '' ? $group : $feed]);
	return '<br /><small title="' . htmlspecialchars("{$group}: {$entry}") . '">' . htmlspecialchars("{$allowed} {$blocked}") . '</small>';
}
