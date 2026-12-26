<?php
/*
 * pfblockerng_credentials.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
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
// The credential sets of feeds (issue #4983): what the Credentials page stores, and how a Groups page's feed uses a set.

const PFB_CREDENTIALS_PAGE = '/pfblockerng/pfblockerng_credentials.php';
// The config.xml section of each kind of group, by the name the pages show
const PFB_CREDENTIALS_GROUPS = ['IPv4' => 'pfblockernglistsv4', 'IPv6' => 'pfblockernglistsv6', 'DNSBL' => 'pfblockerngdnsbl'];
// What a secret or a header holds. pfSense 2.8 writes an accented letter as an entity XML does not know, then restores its last backup of config.xml
const PFB_CREDENTIALS_TEXT = '/^[\x20-\x7e]*$/D';
// The columns of a Groups page's feed row that hold its use of a credential set. `auth` (none, basic or bearer) and `bearer` are only
// posted: a bearer token is stored as the Authorization header it is
const PFB_FEED_CREDENTIAL_CELLS = ['credential', 'auth', 'basic_user', 'basic_password', 'bearer', 'headers'];
// Issues #5692 and #6119: the cells of a feed's row with its own ID and that of its feed in the feeds catalog, and that say whether its source and its pre-process script are the catalog's
const PFB_FEED_CATALOG_CELLS = ['id', 'catalog_feed', 'catalog_source', 'catalog_script'];

/** The ID of a stored feed, its row's `id` cell: a random UUID (issue #6119). */
const PFB_FEED_ID = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D';

/**
 * The credential sets the feeds catalog declares, by ID: each provider's label, registration page and fields. docs/misc/feeds-catalog.md
 * has the format.
 *
 * @return array<string, array{label: string, register?: string, fields: array<string, array{label: string, secret: bool, was?: list<string>}>}>
 */
function pfb_catalog_credentials(): array {
	return pfb_feeds_catalog()['credentials'] ?? [];
}

/**
 * The fields of the credential set $id by name, each with what the catalog says of it: the catalog's, stored or not, then those only the
 * stored set has, with NULL. A renamed field's old name is none.
 *
 * @param array<string, string> $values the set's values by field
 * @return array<string, ?array{label: string, secret: bool, was?: list<string>}>
 */
function pfb_credential_set_fields(string $id, array $values): array {
	$fields = pfb_catalog_credentials()[$id]['fields'] ?? [];
	return $fields + array_fill_keys(array_diff(array_keys($values), ...array_column($fields, 'was')), NULL);
}

/**
 * A catalog feed, or an alternate of one, as a group's new row: disabled, with its use of its credential set, and the built-in
 * pre-script that reads it when it is no plain text (issue #5136). Its source and script are the catalog's from then on (issue #5692).
 *
 * @param array<string, mixed> $feed
 * @return array<string, mixed>
 */
function pfb_catalog_feed_row(array $feed): array {
	$headers = $feed['headers'] ?? [];
	return ['state' => 'Disabled', 'url' => $feed['url'] ?? '', 'header' => $feed['header'] ?? ''] + pfb_feed_credential_cells([
		'credential' => $feed['credential'] ?? '', 'basic_user' => $feed['basic'][0] ?? '', 'basic_password' => $feed['basic'][1] ?? '',
		'headers' => implode(' | ', array_map(static fn(string $name, string $value): string => "{$name}: {$value}", array_keys($headers), $headers))])
		+ (($feed['script'] ?? '') === '' ? [] : ['script_pre' => $feed['script']])
		+ (($feed['id'] ?? '') === '' ? [] : ['catalog_feed' => $feed['id']] + (pfb_catalog_source_usable([], $feed) ? ['catalog_source' => 'on'] : []) + ['catalog_script' => 'on']);
}

/** @return array<string, array<string, mixed>> the feeds and alternates of the catalog in use for $gtype (`ipv4`, `ipv6` or `dnsbl`), by ID */
function pfb_catalog_feeds(string $gtype): array {
	$feeds = [];
	foreach (pfb_feeds_catalog()[$gtype] ?? [] as $group) {
		foreach ($group['feeds'] ?? [] as $feed) {
			array_push($feeds, $feed, ...$feed['alternate'] ?? []);
		}
	}
	return array_column(array_filter($feeds, static fn(array $feed): bool => ($feed['id'] ?? '') !== ''), NULL, 'id');
}

/** The cells of a row that are its source: the address and the use of a credential set, without the empty ones. */
function pfb_feed_source_cells(array $row): array {
	return array_filter(array_intersect_key($row, array_flip(['url', ...PFB_FEED_CREDENTIAL_CELLS])), static fn(mixed $v): bool => $v !== '');
}

/** Whether a row can take the source of the catalog's $feed, by Core's rules: its format is a download, and the user need not fill in the address. */
function pfb_catalog_source_usable(array $row, array $feed): bool {
	return is_string($row['format'] ?? '') && !in_array(strtolower($row['format'] ?? ''), PFB_CORE_FEED_FORMATS_WITHOUT_SET, TRUE)
		&& !str_contains($feed['url'], '_API_KEY_');
}

/**
 * A stored feed's $row as an Update runs it (Core's settings.Store.UseCatalog): with the source and the script that the catalog has now, where
 * it takes them from there. A row whose ID is not among $feeds (pfb_catalog_feeds()) has its own.
 */
function pfb_catalog_row_now(array $row, array $feeds): array {
	$id = $row['catalog_feed'] ?? '';
	$feed = is_string($id) ? $feeds[$id] ?? NULL : NULL;
	if ($feed === NULL) {
		return $row;
	}
	$now = pfb_catalog_feed_row($feed);
	if (($row['catalog_source'] ?? '') === 'on' && pfb_catalog_source_usable($row, $feed)) {
		$row = array_diff_key($row, array_flip(PFB_FEED_CREDENTIAL_CELLS), ['url' => '']) + pfb_feed_source_cells($now);
	}
	if (($row['catalog_script'] ?? '') === 'on') {
		$row = array_diff_key($row, ['script_pre' => '']) + array_intersect_key($now, ['script_pre' => '']);
	}
	return $row;
}

/** A new ID for a stored feed: a UUID of version 4. */
function pfb_feed_id_new(): string {
	$bytes = random_bytes(16);
	$bytes[6] = chr(ord($bytes[6]) & 0x0f | 0x40);
	$bytes[8] = chr(ord($bytes[8]) & 0x3f | 0x80);
	return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
}

/**
 * A stored feed's $row with an ID of its own and, when it had none (an earlier version, or a sync from one), its place in the catalog
 * (issue #6119). Only here does an address or a name say which of $feeds (pfb_catalog_feeds()) a row is, in this order:
 * 1. the feed that has its address, or that has it when a former address, http for https, a key and a login do not count;
 * 2. of several such feeds, the one with its name, former or of today;
 * 3. without one, the feed whose former ID (`legacy_id`) is its name.
 */
function pfb_feed_row_identify(array $row, array $feeds): array {
	if (is_string($row['id'] ?? NULL) && preg_match(PFB_FEED_ID, $row['id']) === 1) {
		return $row;
	}
	$row = ['id' => pfb_feed_id_new()] + $row;
	if (isset($row['catalog_feed'])) {
		return $row;	// just added from the Feeds page
	}
	$url = is_string($row['url'] ?? NULL) ? $row['url'] : '';
	$name = is_string($row['header'] ?? NULL) ? strtolower($row['header']) : '';
	$bare = static fn(string $url): string => preg_replace('~^https?://~', '', $url);
	$at = static fn(array $feed): bool => array_filter([$feed['url'], ...$feed['past_urls'] ?? []],
		static fn(string $known): bool => $bare(pfb_catalog_feed_url($url, $known)) === $bare($known)) !== [];
	$found = $url === '' ? [] : (array_filter($feeds, static fn(array $feed): bool => $feed['url'] === $url) ?: array_filter($feeds, $at));
	$named = array_filter($found ?: $feeds, static fn(array $feed): bool => $name !== ''
		&& in_array($name, [$feed['legacy_id'] ?? '', $found === [] ? '' : strtolower($feed['header'])], TRUE));
	$feed = reset($named) ?: reset($found);
	return $feed === FALSE ? $row : pfb_feed_row_link($row, $feed);
}

/**
 * A stored feed's $row as the catalog's $feed: with exactly its source, it takes that one from the catalog from now on, and the script too if
 * it is the same, so it downloads what it did. Any other is a variant of the feed, with the source it has.
 */
function pfb_feed_row_link(array $row, array $feed): array {
	$row = ['catalog_feed' => $feed['id']] + $row;
	if (($row['url'] ?? NULL) !== $feed['url'] || !pfb_catalog_source_usable($row, $feed)
	    || pfb_feed_source_cells($row) != pfb_feed_source_cells(pfb_catalog_feed_row($feed))) {
		return $row;
	}
	return ['catalog_source' => 'on'] + (($row['script_pre'] ?? '') === ($feed['script'] ?? '') ? ['catalog_script' => 'on'] : []) + $row;
}

/**
 * The catalog's $feed, or the alternate of it that the user chose on the Feeds page.
 *
 * @param array<string, mixed> $choices the section pfblockerngglobal, which has each choice as `feed_alt_<ID of the feed>`, or from an
 *   earlier version `feed_alt_<name>` with `alt_<name>`
 * @return array<string, mixed>
 */
function pfb_catalog_feed_chosen(array $feed, array $choices): array {
	$chosen = $choices['feed_alt_' . ($feed['id'] ?? '')] ?? NULL;
	$former = $chosen === NULL ? $choices['feed_alt_' . ($feed['legacy_id'] ?? '')] ?? NULL : NULL;
	foreach ($feed['alternate'] ?? [] as $alternate) {
		if (isset($alternate['id']) && $alternate['id'] === $chosen
		    || isset($alternate['legacy_id']) && is_string($former) && strtolower($former) === "alt_{$alternate['legacy_id']}") {
			return $alternate;
		}
	}
	return $feed;
}

/**
 * A posted Groups page form with the ID and the three catalog cells of each feed row. A row that posts no ID, or that of a row before it
 * (Add copies one), gets a new one. The row posts its catalog feed in one selection, `<ID>` for the
 * catalog's source or `own:<ID>` for its own, and the catalog's script as `catalog:<the script it had>`. A row with the catalog's source
 * has the one of $feeds (pfb_catalog_feeds()), whatever its other columns say.
 *
 * @param array<mixed> $post
 * @param array<string, array<string, mixed>> $feeds
 * @return array<mixed>
 */
function pfb_catalog_feed_post(array $post, array $feeds): array {
	$ids = [];
	foreach (array_unique(preg_filter('/^\w+-(\d+)$/D', '$1', array_keys($post))) as $n) {
		$text = static fn(string $column): string => is_string($post["{$column}-{$n}"] ?? NULL) ? $post["{$column}-{$n}"] : '';
		$own = str_starts_with($text('catalog_source'), 'own:');
		$catalog_id = substr($text('catalog_source'), $own ? 4 : 0);
		$catalog_id = preg_match(PFB_CATALOG_FEED_ID, $catalog_id) === 1 ? $catalog_id : '';
		$feed = $feeds[$catalog_id] ?? NULL;
		$source = $catalog_id !== '' && !$own && pfb_catalog_source_usable(['format' => $text('format')], $feed ?? ['url' => '']);
		$id = $text('id');
		$id = preg_match(PFB_FEED_ID, $id) === 1 && !isset($ids[$id]) ? $id : pfb_feed_id_new();
		$ids[$id] = TRUE;
		$row = ['id' => $id, 'catalog_feed' => $catalog_id, 'catalog_source' => $source ? 'on' : '', 'catalog_script' => ''];
		if (str_starts_with($text('script_pre'), 'catalog:')) {
			$row['catalog_script'] = $catalog_id === '' ? '' : 'on';
			$row['script_pre'] = $feed === NULL ? substr($text('script_pre'), strlen('catalog:')) : $feed['script'] ?? '';
		}
		if ($source && $feed !== NULL) {
			$row += pfb_feed_source_columns(pfb_catalog_feed_row($feed));
		}
		foreach ($row as $column => $value) {
			$post["{$column}-{$n}"] = $value;
		}
	}
	return $post;
}

/** The source of a stored $row as the columns that the Groups page posts for it. */
function pfb_feed_source_columns(array $row): array {
	[$auth, $bearer, $headers] = pfb_feed_authentication($row);
	return ['url' => $row['url'], 'credential' => $row['credential'] ?? '', 'auth' => $auth, 'basic_user' => $row['basic_user'] ?? '',
		'basic_password' => $row['basic_password'] ?? '', 'bearer' => $bearer, 'headers' => $headers];
}

/**
 * The upgrade's pfb_feed_row_identify() of every stored feed.
 *
 * @param array<string, mixed> $sections the IPv4, IPv6 and DNSBL groups, by config path
 * @return ?array<string, array<mixed>> the sections that changed, NULL for none
 */
function pfb_feed_ids_migrate(array $sections): ?array {
	$changed = [];
	foreach (PFB_CREDENTIALS_GROUPS as $kind => $section) {
		$path = "installedpackages/{$section}/config";
		$feeds = pfb_catalog_feeds(strtolower($kind));
		foreach (is_array($sections[$path] ?? NULL) ? $sections[$path] : [] as $g => $group) {
			foreach (is_array($group) && is_array($group['row'] ?? NULL) ? $group['row'] : [] as $r => $row) {
				if (is_array($row) && ($now = pfb_feed_row_identify($row, $feeds)) !== $row) {
					$sections[$path][$g]['row'][$r] = $now;
					$changed[$path] = $sections[$path];
				}
			}
		}
	}
	return $changed === [] ? NULL : $changed;
}

/**
 * The upgrade of the Feeds page's choices of an alternate: `feed_alt_<name>` with `alt_<name>` becomes `feed_alt_<ID>` with an ID
 * (issue #6119). The feed itself needs no choice.
 *
 * @param array<string, mixed> $global the section pfblockerngglobal
 * @return ?array<string, mixed> NULL when nothing changed
 */
function pfb_feed_alternates_migrate(array $global): ?array {
	$now = $global;
	foreach (['ipv4', 'ipv6', 'dnsbl'] as $gtype) {
		foreach (pfb_catalog_feeds($gtype) as $feed) {
			$key = 'feed_alt_' . ($feed['legacy_id'] ?? '');
			if (!isset($feed['alternate'], $global[$key])) {
				continue;
			}
			unset($now[$key]);
			$chosen = pfb_catalog_feed_chosen($feed, $global)['id'];
			if ($chosen !== $feed['id']) {
				$now["feed_alt_{$feed['id']}"] = $chosen;
			}
		}
	}
	return $now === $global ? NULL : $now;
}

/**
 * A stored feed's source $url as the source $catalog_url of a catalog feed, keeping its own http or https, when the two differ only in a
 * login, or in a key and what $url adds right after it, as feeds added before the catalog had credential sets do; else $url.
 */
function pfb_catalog_feed_url(string $url, string $catalog_url): string {
	$rest = explode('://', $catalog_url, 2)[1] ?? '';
	$pattern = preg_replace('/\\\\\{\w+\\\\\}|_API_KEY_/', '.+', preg_quote($rest, '~'));
	return $rest !== '' && preg_match("~^(https?://)(?:[^/?#]*@)?{$pattern}$~D", $url, $m) === 1 ? $m[1] . $rest : $url;
}

/**
 * The values that the stored source $url holds where the catalog's $feed takes its credential set's fields, by field: those of a key or
 * a login as the server reads them. NULL when $url is not that feed's source with each field filled in and nothing else changed, or
 * when a set cannot hold a value.
 *
 * @param array<string, mixed> $feed
 * @return ?array<string, string>
 */
function pfb_catalog_feed_values(string $url, array $feed): ?array {
	[$url, $login] = pfb_core_feed_url_read($url, 'auto');
	$template = $feed['url'];
	$basic = $feed['basic'] ?? [];
	$query = static fn(string $source, int $offset): bool => str_contains(substr($source, 0, $offset), '?');
	$quoted = preg_quote($template, '~');
	$pattern = preg_replace_callback('/\\\\\{\w+\\\\\}/', static fn(array $m): string => '((?:[^#&%\s{}' . ($query($quoted, $m[0][1]) ? '' : '/?')
		. ']|%[0-9A-Fa-f]{2})+)', $quoted, flags: PREG_OFFSET_CAPTURE);
	if (($login === '') !== ($basic === []) || preg_match("~^{$pattern}$~D", $url, $found) !== 1) {
		return NULL;
	}
	$values = [];
	preg_match_all('/\{(\w+)\}/', $template, $fields, PREG_OFFSET_CAPTURE);
	foreach ($fields[1] as $i => [$field, $offset]) {
		$values[$field] = $query($template, $offset) ? urldecode($found[$i + 1]) : rawurldecode($found[$i + 1]);
	}
	if ($basic !== []) {
		// what Go's URL parser takes for userinfo, as Core decodes it; a user with a colon cannot be sent as Basic credentials
		if (preg_match('/^(?:[A-Za-z0-9._~!$&\'()*+,;=:@-]|%[0-9A-Fa-f]{2})+$/D', $login) !== 1) {
			return NULL;
		}
		[$user, $password] = array_map('rawurldecode', array_pad(explode(':', $login, 2), 2, ''));
		$values[$basic[0]] = str_contains($user, ':') ? '' : $user;
		$values[$basic[1]] = $password;
	}
	$unusable = static fn(string $v): bool => $v === '' || str_contains($v, '_API_KEY_') || preg_match(PFB_CREDENTIALS_TEXT, $v) !== 1;
	return $values === [] || array_filter($values, $unusable) !== [] ? NULL : $values;
}

/**
 * The stored lists in $sections with each feed that has its key or login in a catalog feed's source moved to the provider's credential
 * set. A set keeps a value it has: a feed with another one stays as it is. Of two feeds with different keys, an enabled one goes first.
 * A FLEX feed stays as it is: Core never relaxes the certificate check for a feed with a set, so it would no longer download.
 *
 * @param array<string, mixed> $sections the credential sets and the IPv4, IPv6 and DNSBL groups, by config path
 * @return array{0: array<string, array<mixed>>, 1: list<array{0: string, 1: string}>, 2: list<array{0: string, 1: string}>} the sections
 *   that changed; each moved feed, `<kind> | <group> | <feed>`, with its set; each feed whose set holds another value, with that set
 */
function pfb_feed_credentials_convert(array $sections): array {
	$catalog = pfb_feeds_catalog();
	$feeds = [];
	foreach (['ipv4', 'ipv6', 'dnsbl'] as $type) {
		foreach (array_merge(...array_values(array_column($catalog[$type] ?? [], 'feeds'))) as $feed) {
			array_push($feeds, $feed, ...$feed['alternate'] ?? []);
		}
	}
	$feeds = array_filter($feeds, static fn(array $feed): bool => isset($feed['credential']));

	$rows = [];
	$text = static fn(mixed $v): string => is_scalar($v) ? (string) $v : '';
	foreach (PFB_CREDENTIALS_GROUPS as $kind => $section) {
		$path = "installedpackages/{$section}/config";
		foreach (is_array($sections[$path] ?? NULL) ? $sections[$path] : [] as $g => $group) {
			foreach (is_array($group) && is_array($group['row'] ?? NULL) ? $group['row'] : [] as $r => $row) {
				if (is_array($row) && is_string($row['url'] ?? NULL) && ($row['credential'] ?? '') === '' && ($row['state'] ?? '') !== 'Flex'
				    && is_string($row['format'] ?? '') && !in_array(strtolower($row['format'] ?? ''), PFB_CORE_FEED_FORMATS_WITHOUT_SET, TRUE)) {
					$rows[] = [$path, $g, $r, $row, "{$kind} | " . $text($group['aliasname'] ?? '') . ' | ' . $text($row['header'] ?? ''),
						in_array('Disabled', [$group['action'] ?? '', $row['state'] ?? ''], TRUE), strtolower($kind)];
				}
			}
		}
	}
	usort($rows, static fn(array $a, array $b): int => $a[5] <=> $b[5]);

	$held = pfb_credential_sets();
	$new = $changed = $moved = $kept = [];
	foreach ($rows as [$path, $g, $r, $row, $name, , $gtype]) {
		foreach ($feeds as $feed) {
			$values = pfb_catalog_feed_values($row['url'], $feed);
			if ($values === NULL) {
				continue;
			}
			$set = $feed['credential'];
			$has = array_filter($held[$set] ?? [], static fn(string $v): bool => $v !== '');
			if (array_diff_assoc(array_intersect_key($has, $values), $values) !== []) {
				$kept[] = [$name, $set];
			} else {
				$new[$set] = ($new[$set] ?? []) + array_diff_key($values, $has);
				$held[$set] = $values + $has;
				$row = pfb_feed_source_cells(pfb_catalog_feed_row($feed)) + $row;
				$own = is_string($row['catalog_feed'] ?? NULL) ? pfb_catalog_feeds($gtype)[$row['catalog_feed']] ?? NULL : NULL;
				$sections[$path][$g]['row'][$r] = $own === NULL ? $row : pfb_feed_row_link($row, $own);
				$changed[$path] = $sections[$path];
				$moved[] = [$name, $set];
			}
			break;
		}
	}

	$path = PFB_SECTIONS['credentials'];
	$sets = is_array($sections[$path] ?? NULL) ? array_values($sections[$path]) : [];
	foreach (array_filter($new) as $id => $values) {
		$i = array_key_first(array_filter($sets, static fn(mixed $set): bool => is_array($set) && ($set['id'] ?? NULL) === $id)) ?? count($sets);
		$items = array_filter(is_array($sets[$i]['item'] ?? NULL) ? $sets[$i]['item'] : [],
			static fn(mixed $item): bool => is_array($item) && is_string($item['name'] ?? NULL));
		$items = array_column($items, NULL, 'name');
		foreach ($values as $name => $value) {
			$items[$name] = ['name' => $name, 'value' => $value];
		}
		$sets[$i] = ['id' => $id, 'item' => array_values($items)];
		$changed[$path] = $sets;
	}
	return [$changed, $moved, $kept];
}

/**
 * The upgrade's pfb_feed_credentials_convert(). A firewall that sends its feeds to others only says what it found: one of them may still
 * run a version that cannot read the new sources, so the administrator converts on the Credentials page once all are upgraded.
 *
 * @param array<string, mixed> $sections
 * @param ?callable(string): void $log where each feed is reported (default: the installer's update_status())
 * @return ?array<string, array<mixed>> the sections that changed, NULL for none
 */
function pfb_feed_credentials_migrate(array $sections, ?callable $log = NULL): ?array {
	$log ??= 'update_status';
	[$changed, $moved, $kept] = pfb_feed_credentials_convert($sections);
	foreach ($kept as [$feed, $set]) {
		$log("\npfBlockerNG: [ {$feed} ] keeps the key or login in its source, because the credential set {$set} holds another one (issue #4983)");
	}
	if ($moved !== [] && in_array(config_get_path(PFB_SECTIONS['sync'] . '/varsynconchanges'), ['auto', 'manual'], TRUE)) {
		$log("\npfBlockerNG: " . count($moved) . ' feed(s) have a key or login in their source. This firewall sends its feeds by HA sync, so they stay'
			. ' as they are: move them under Feeds > Credentials once every firewall runs this version (issue #4983)');
		return NULL;
	}
	foreach ($moved as [$feed, $set]) {
		$log("\npfBlockerNG: moved the key or login of [ {$feed} ] from its source to the credential set {$set} (issue #4983)");
	}
	return $changed === [] ? NULL : $changed;
}

/** The Credentials page's pfb_feed_credentials_convert() of the stored configuration: why nothing was stored, NULL when it was. */
function pfb_feed_credentials_move(): ?string {
	return pfb_credentials_write(static fn(): array|string => pfb_feed_credentials_convert(pfb_feed_credentials_sections())[0]
		?: gettext('No feed has a key or login in its source that can move to a credential set.'), 'moved feed keys to credential sets');
}

/** @return array<string, array<mixed>> the stored sections pfb_feed_credentials_convert() works on, by config path */
function pfb_feed_credentials_sections(): array {
	$paths = [PFB_SECTIONS['credentials'], ...array_map(static fn(string $s): string => "installedpackages/{$s}/config", array_values(PFB_CREDENTIALS_GROUPS))];
	return array_map(PfbConfig::readSection(...), array_combine($paths, $paths));
}

/**
 * The stored credential sets as Core uses them: each set's values by field, '' for one that is missing. A field the catalog renamed
 * (`was`) is there by each of its names, as in Core (settings.Store.UseCatalog). The values are secrets: a
 * page shows only whether one is there.
 *
 * @return array<string, array<string, string>>
 */
function pfb_credential_sets(): array {
	$sets = [];
	foreach (pfb_core_credentials_settings()['sets'] as $set) {
		$values = array_column($set['values'], 'value', 'name');
		foreach (pfb_catalog_credentials()[$set['id']]['fields'] ?? [] as $name => $field) {
			$names = [$name, ...$field['was'] ?? []];
			$held = array_key_first(array_intersect_key(array_flip($names), $values));	// the first of the names that is stored
			if ($held !== NULL) {
				$values += array_fill_keys($names, $values[$held]);
			}
		}
		$sets[$set['id']] = $values;
	}
	return $sets;
}

/**
 * The feeds and hooks that name each credential set, in any state: a disabled feed or hook keeps its set.
 *
 * @return array<string, list<string>> set => each feed as `<kind>: <group> / <header>`, then each hook as `Hook: <description or script>`
 */
function pfb_credential_set_uses(): array {
	$uses = [];
	foreach (PFB_CREDENTIALS_GROUPS as $kind => $section) {
		$feeds = pfb_catalog_feeds(strtolower($kind));
		foreach (PfbConfig::readSection("installedpackages/{$section}/config") as $group) {
			foreach (is_array($group) && is_array($group['row'] ?? NULL) ? $group['row'] : [] as $row) {
				// the stored one too: Core falls back to it where its catalog lacks the feed (issue #5692)
				$sets = is_array($row) ? [$row['credential'] ?? '', pfb_catalog_row_now($row, $feeds)['credential'] ?? ''] : [];
				foreach (array_unique(array_filter($sets, static fn(mixed $set): bool => is_string($set) && $set !== '')) as $set) {
					$uses[$set][] = "{$kind}: " . ($group['aliasname'] ?? '') . ' / ' . ($row['header'] ?? '');
				}
			}
		}
	}
	foreach (pfb_hook_rows(config_get_path('installedpackages/pfblockerng/config/0', [])) as $hook) {
		if (!is_array($hook) || !is_string($hook['script'] ?? NULL) || !str_ends_with($hook['script'], '.star')) {
			continue; // Core gives sets to a Starlark hook alone
		}
		$label = is_string($hook['description'] ?? NULL) && trim($hook['description']) !== '' ? trim($hook['description']) : $hook['script'];
		foreach (pfb_hook_credential_sets($hook['credential_sets'] ?? NULL) as $set) {
			$uses[$set][] = "Hook: {$label}";
		}
	}
	return $uses;
}

/**
 * Why a Hooks page row cannot choose the credential sets $posted names (issue #5490): only a Starlark hook has them, and an enabled one
 * needs each set on this firewall with a value in every field, as Core runs it. A disabled hook may name a set this firewall lacks.
 *
 * @return list<string>
 */
function pfb_hook_credential_errors(string $script, bool $enabled, mixed $posted): array {
	if ($posted === NULL) {
		return [];
	}
	if (!is_array($posted) || array_filter($posted, static fn(mixed $id): bool => !is_string($id) || preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $id) !== 1) !== []) {
		return [gettext('A credential set name is not valid.')];
	}
	if ($posted !== [] && !str_ends_with($script, '.star')) {
		return [gettext('Only a Starlark (.star) hook can use credential sets.')];
	}
	$errors = [];
	$sets = $enabled ? pfb_credential_sets() : [];
	foreach ($enabled ? array_unique($posted) : [] as $id) {
		if (!isset($sets[$id])) {
			$errors[] = sprintf(gettext('The credential set %s does not exist on this firewall. Add it under Feeds > Credentials, or disable this hook.'), $id);
			continue;
		}
		foreach ($sets[$id] as $field => $value) {
			if ($value === '') {
				$errors[] = sprintf(gettext('The credential set %1$s has no value for %2$s. Fill it in under Feeds > Credentials, or disable this hook.'), $id, $field);
			}
		}
	}
	return $errors;
}

/** The Credentials page, on the editor of the set $set when one is named. */
function pfb_credential_set_url(string $set): string {
	return PFB_CREDENTIALS_PAGE . ($set === '' ? '' : '?act=edit&id=' . urlencode($set));
}

/**
 * The notice for a credential set that feeds wait for.
 *
 * @param list<string> $fields the fields without a usable value; none when this firewall has no such set
 */
function pfb_credential_missing_notice(string $set, array $fields): string {
	return $fields === []
		? sprintf(gettext('The credential set %s does not exist on this firewall. Feeds that use it are not downloaded and keep their last list. Add it under Feeds > Credentials.'), $set)
		: sprintf(gettext('The credential set %1$s has no usable value for %2$s. Feeds that need it are not downloaded and keep their last list. Fill it in under Feeds > Credentials.'),
			$set, implode(', ', $fields));
}

/**
 * Store the sections $change makes, then tell Core and mark the change for an apply.
 *
 * @param callable(): (array<string, array<mixed>>|string) $change the new sections by config path, or why not
 * @return ?string why nothing was stored, NULL when it was
 */
function pfb_credentials_write(callable $change, string $description): ?string {
	$sections = $change();
	if (is_string($sections)) {
		return $sections;
	}
	foreach ($sections as $path => $section) {
		PfbConfig::writeSection($path, $section);
	}
	if (pfb_dns_config_write_failed(write_config("pfBlockerNG: {$description}"))) {
		return gettext('Credentials: the configuration could not be written, so nothing was saved. Save again in a moment.');
	}
	pfb_mark_pending_changes();
	pfb_core_settings_changed(NULL, TRUE);
	return NULL;
}

/**
 * Store the sets $change makes of the stored ones, by pfb_credentials_write().
 *
 * @param callable(array<string, array<mixed>>): (array<string, array<mixed>>|string) $change stored sets by id => the new ones, or why not
 * @return ?string why nothing was stored, NULL when it was
 */
function pfb_credential_sets_change(callable $change, string $description): ?string {
	return pfb_credentials_write(static function () use ($change): array|string {
		$stored = [];
		foreach (array_filter(PfbConfig::readSection(PFB_SECTIONS['credentials']), 'is_array') as $set) {
			$stored[$set['id'] ?? ''] ??= $set;	// the first of two with one id, as Core reads them
		}
		$sets = $change($stored);
		return is_string($sets) ? $sets : [PFB_SECTIONS['credentials'] => array_values($sets)];
	}, $description);
}

/**
 * Store a set as its editor posts it: `loaded` the set it was opened on ('' for a new one), `id`, and rows of `name-N`, `value-N` and
 * `clear-N`. A blank value keeps the stored one, unless Clear removes it. A field whose row is gone is removed. `stored` names the fields
 * that had a value when the editor was drawn: a blank one that has none now, as the catalog renamed it no more, is not saved as empty.
 *
 * @param array<mixed> $post
 * @return list<string> why it was not stored; none when it was
 */
function pfb_credential_set_save(array $post): array {
	if (array_filter($post, static fn(mixed $v): bool => !is_string($v)) !== []) {
		return [gettext('Invalid value submitted.')];
	}
	$loaded = $post['loaded'] ?? '';
	$id = trim($post['id'] ?? '');
	$errors = [];
	if (preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $id) !== 1) {
		$errors[] = gettext('Name must be 1 to 64 letters, digits, underscores or hyphens.');
	} elseif ($loaded !== '' && $loaded !== $id) {
		$errors[] = gettext('A credential set cannot be renamed.');
	}
	$fields = [];
	foreach ($post as $key => $name) {
		if (preg_match('/^name-(\d+)$/D', (string) $key, $m) !== 1) {
			continue;
		}
		$name = trim($name);
		$value = $post["value-{$m[1]}"] ?? '';
		if ($name === '' && $value === '') {
			continue;
		}
		if (preg_match('/^[A-Za-z0-9_]+$/D', $name) !== 1) {
			$errors[] = gettext('Field names must be letters, digits or underscores.');
		} elseif (isset($fields[$name])) {
			$errors[] = sprintf(gettext('The field %s is given twice.'), $name);
		} elseif (preg_match(PFB_CREDENTIALS_TEXT, $value) !== 1) {
			$errors[] = sprintf(gettext('The value of %s must be printable ASCII characters.'), $name);
		} else {
			$fields[$name] = [$value, isset($post["clear-{$m[1]}"])];
		}
	}
	if ($fields === [] && $errors === []) {
		$errors[] = gettext('A credential set needs at least one field.');
	}
	if ($errors !== []) {
		return $errors;
	}
	$refused = pfb_credential_sets_change(static function (array $sets) use ($post, $loaded, $id, $fields): array|string {
		if ($loaded === '' && isset($sets[$id])) {
			return sprintf(gettext('A credential set %s already exists.'), $id);
		}
		if ($loaded !== '' && !isset($sets[$id])) {
			return sprintf(gettext('The credential set %s was removed by another save.'), $id);
		}
		$stored = pfb_credential_sets()[$id] ?? [];
		$shown = explode(' ', $post['stored'] ?? '');
		$item = [];
		foreach ($fields as $name => [$value, $clear]) {
			if ($value === '' && !$clear && ($stored[$name] ?? '') === '' && in_array((string) $name, $shown, TRUE)) {
				return sprintf(gettext('The value of %s is not stored by that name any more, so nothing was saved. Open the credential set again.'), $name);
			}
			$item[] = ['name' => (string) $name, 'value' => $value !== '' || $clear ? $value : $stored[$name] ?? ''];
		}
		$sets[$id] = ['id' => $id, 'item' => $item];
		return $sets;
	}, "saved credential set {$id}");
	return $refused === NULL ? [] : [$refused];
}

/** Delete the set $id, unless a feed names it: why it was not deleted, NULL when it was. */
function pfb_credential_set_delete(string $id): ?string {
	return pfb_credential_sets_change(static function (array $sets) use ($id): array|string {
		if (!isset($sets[$id])) {
			return gettext('The credential set does not exist.');
		}
		$uses = pfb_credential_set_uses()[$id] ?? [];
		if ($uses !== []) {
			return sprintf(gettext('The credential set %1$s is in use and was not deleted: %2$s'), $id, implode(', ', $uses));
		}
		unset($sets[$id]);
		return $sets;
	}, "deleted credential set {$id}");
}

/**
 * The request headers of one line, `Name: value | Other: value`; NULL when a part is none. A bar between spaces starts a new header only
 * when a name and a colon follow; a semicolon or a comma would split common values, such as a browser's User-Agent.
 *
 * @return ?list<array{name: string, value: string}>
 */
function pfb_feed_headers_parse(string $line): ?array {
	$headers = [];
	foreach (trim($line) === '' ? [] : preg_split('/\s+\|\s+(?=[^\s:]+:)/', trim($line)) as $part) {
		if (preg_match('/^([^\s:]+):\s*(.*)$/Ds', $part, $m) !== 1) {
			return NULL;
		}
		$headers[] = ['name' => $m[1], 'value' => rtrim($m[2])];
	}
	return $headers;
}

/** A feed row's stored `headers` as the line the Groups page edits: pfb_feed_headers_parse()'s inverse. */
function pfb_feed_headers_text(mixed $stored): string {
	$part = static fn(mixed $header, string $key): string => is_array($header) && is_string($header[$key] ?? NULL) ? $header[$key] : '';
	$items = is_array($stored) && is_array($stored['item'] ?? NULL) ? $stored['item'] : [];
	return implode(' | ', array_map(static fn(mixed $h): string => $part($h, 'name') . ': ' . $part($h, 'value'), $items));
}

/**
 * How the Groups page shows a feed row's authentication, as stored, or as posted after an input error: the selected kind, the field of
 * the bearer token, and the line of its other headers. Another Authorization header is one of those.
 *
 * @param array<string, mixed> $row
 * @return array{0: string, 1: string, 2: string}
 */
function pfb_feed_authentication(array $row): array {
	$headers = $row['headers'] ?? [];
	if (isset($row['auth'])) {
		return [$row['auth'], $row['bearer'] ?? '', is_string($headers) ? $headers : ''];
	}
	foreach (is_array($headers['item'] ?? NULL) ? $headers['item'] : [] as $i => $header) {
		if (preg_match('/^Authorization: Bearer \{(\w+)\}$/Di', pfb_feed_headers_text(['item' => [$header]]), $m) === 1) {
			unset($headers['item'][$i]);
			return ['bearer', $m[1], pfb_feed_headers_text($headers)];
		}
	}
	return [($row['basic_user'] ?? '') . ($row['basic_password'] ?? '') === '' ? 'none' : 'basic', '', pfb_feed_headers_text($headers)];
}

/**
 * The credential cells a posted feed row stores: those it fills in, its headers as a list.
 *
 * @param array<string, string> $row the posted columns
 * @return array<string, mixed>
 */
function pfb_feed_credential_cells(array $row): array {
	$headers = pfb_feed_headers_parse($row['headers']) ?? [];
	return array_filter(['credential' => $row['credential'], 'basic_user' => $row['basic_user'], 'basic_password' => $row['basic_password']],
		static fn(string $v): bool => $v !== '') + ($headers === [] ? [] : ['headers' => ['item' => $headers]]);
}

/**
 * Why a posted feed row cannot use its credential set as it asks to, by Core's rule (pfb_core_feed_credential_fault()). An enabled feed also
 * needs a value for each field it uses; a disabled one may name a set or a field this firewall does not have.
 *
 * @param array<string, string> $row the posted columns
 * @return list<string>
 */
function pfb_feed_credential_errors(array $row): array {
	$set = $row['credential'];
	if (preg_match('/^[A-Za-z0-9_-]{0,64}$/D', $set) !== 1) {
		return [gettext('The credential set is not valid.')];
	}
	$auth = $row['auth'] ?? '';
	if (!in_array($auth, ['', 'none', 'basic', 'bearer'], TRUE)) {
		return [gettext('The authentication is not valid.')];
	}
	if ($auth === 'basic' && $row['basic_user'] . $row['basic_password'] === '') {
		return [gettext('Basic auth needs the name of the field that holds the user, the password, or both.')];
	}
	if ($auth === 'bearer' && preg_match('/^[A-Za-z0-9_]+$/D', $row['bearer']) !== 1) {
		return [gettext('Bearer token needs the name of the field that holds the token, not the token itself.')];
	}
	$headers = pfb_feed_headers_parse($row['headers']);
	if ($headers === NULL) {
		return [gettext('Headers must be written as Name: value, separated by a bar with a space on each side: Name: value | Other: value.')];
	}
	if (preg_match(PFB_CREDENTIALS_TEXT, $row['headers']) !== 1) {
		return [gettext('Headers must be printable ASCII characters.')];
	}
	$format = strtolower($row['format']);
	[$url, $credentials] = pfb_core_feed_url_read($row['url'], $format);
	$basic = [$row['basic_user'], $row['basic_password']];
	$fault = pfb_core_feed_credential_fault(['format' => $format, 'url' => $url, 'credentials' => $credentials, 'credential' => $set,
		'basicUser' => $basic[0], 'basicPassword' => $basic[1], 'headers' => $headers]);
	if ($fault !== NULL) {
		return ["Credentials: {$fault}."];
	}
	if ($set === '' || $row['state'] === 'Disabled') {
		return [];
	}
	$values = pfb_credential_sets()[$set] ?? NULL;
	if ($values === NULL) {
		return [sprintf(gettext('The credential set %s does not exist on this firewall. Add it under Feeds > Credentials, or disable this feed.'), $set)];
	}
	preg_match_all('/\{([A-Za-z0-9_]+)\}/', implode("\n", [$url, ...array_column($headers, 'value')]), $m);
	$used = array_unique(array_filter([...$m[1], ...$basic], static fn(string $v): bool => $v !== ''));
	$unknown = array_filter($used, static fn(string $f): bool => !isset($values[$f]));
	if ($unknown !== []) {
		return [sprintf(gettext('The credential set %1$s has no field %2$s.'), $set, implode(', ', $unknown))];
	}
	$missing = array_filter($used, static fn(string $f): bool => $values[$f] === '');
	if ($missing !== []) {
		return [sprintf(gettext('The credential set %1$s has no value for %2$s. Fill it in under Feeds > Credentials, or disable this feed.'), $set, implode(', ', $missing))];
	}
	if (str_contains($values[$basic[0]] ?? '', ':')) {
		return [sprintf(gettext('The value of %1$s in the credential set %2$s holds a colon, which a Basic user name cannot.'), $basic[0], $set)];
	}
	return [];
}

/**
 * The feeds among stored $rows that send a credential set's values, or a login in their source, without encryption, by header.
 *
 * @param array<mixed> $rows
 * @return list<string>
 */
function pfb_feed_credentials_over_http(array $rows): array {
	return array_values(array_column(array_filter($rows, static fn(mixed $row): bool => is_array($row) && ($row['state'] ?? '') !== 'Disabled'
		&& preg_match(($row['credential'] ?? '') !== '' ? '~^http://~i' : '~^http://[^/?#]*@~i', $row['url'] ?? '') === 1), 'header'));
}

/** The tab rows of the Feeds pages, on the sub-tab $active: `ipv4`, `ipv6`, `dnsbl` or `credentials`. */
function pfb_feeds_display_tabs(string $active): void {
	$tab_array	= array();
	$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_general.php');
	$tab_array[]	= array(gettext('IP'),		FALSE,	'/pfblockerng/pfblockerng_ip.php');
	$tab_array[]	= array(gettext('DNS'),		FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
	$tab_array[]	= array(gettext('Update'),	FALSE,	'/pfblockerng/pfblockerng_update.php');
	$tab_array[]	= array(gettext('Reports'),	FALSE,	'/pfblockerng/pfblockerng_alerts.php' . pfb_alerts_default_page());
	$tab_array[]	= array(gettext('Feeds'),	TRUE,	'/pfblockerng/pfblockerng_feeds.php');
	$tab_array[]	= array(gettext('Logs'),	FALSE,	'/pfblockerng/pfblockerng_log.php');
	$tab_array[]	= array(gettext('Diagnostics'),	FALSE,	'/pfblockerng/pfblockerng_diagnostics.php');
	$tab_array[]	= array(gettext('Sync'),	FALSE,	'/pfblockerng/pfblockerng_sync.php');
	pfb_software_add_tab($tab_array);
	display_top_tabs($tab_array, TRUE);

	$tab_array	= array();
	$tab_array[]	= array(gettext('IPv4'),	$active === 'ipv4',	'/pfblockerng/pfblockerng_feeds.php?type=ipv4');
	$tab_array[]	= array(gettext('IPv6'),	$active === 'ipv6',	'/pfblockerng/pfblockerng_feeds.php?type=ipv6');
	$tab_array[]	= array(gettext('DNSBL'),	$active === 'dnsbl',	'/pfblockerng/pfblockerng_feeds.php?type=dnsbl');
	$tab_array[]	= array(gettext('Credentials'),	$active === 'credentials',	PFB_CREDENTIALS_PAGE);
	display_top_tabs($tab_array, TRUE);
	pfb_print_pending_changes_box();
}

/** A posted Groups page row: its columns as text, by name, with only what its selected authentication uses. */
function pfb_feed_posted_row(array $post, string $n): array {
	$row = [];
	foreach (['format', 'state', 'url', ...PFB_FEED_CREDENTIAL_CELLS] as $column) {
		$row[$column] = (string) ($post["{$column}-{$n}"] ?? '');
	}
	if (in_array($row['auth'], ['none', 'bearer'], TRUE)) {
		$row['basic_user'] = $row['basic_password'] = '';
	}
	if ($row['auth'] === 'bearer' && pfb_feed_headers_parse($row['headers']) !== NULL) {	// else it would hide the malformed line
		$row['headers'] = "Authorization: Bearer {{$row['bearer']}}" . ($row['headers'] === '' ? '' : " | {$row['headers']}");
	}
	return $row;
}
