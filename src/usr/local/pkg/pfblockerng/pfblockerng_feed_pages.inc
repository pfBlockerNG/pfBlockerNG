<?php
/*
 * pfblockerng_feed_pages.inc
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
// What the pages of feeds and groups do (issue #6119): they read a posted form, say what is wrong with it, and store it.

/** The kinds of a stored feed, as the pages tell them apart. */
const PFB_FEED_TYPED = 'typed';		// a Custom Source: its content is typed
const PFB_FEED_CATALOG = 'catalog';	// a feed of the catalog, as the catalog has it
const PFB_FEED_VARIANT = 'variant';	// the user's own version of one
const PFB_FEED_OWN = 'own';

/** The page that edits a feed of $gtype: $id is a stored one, and $new `download` or `typed` a new one. */
function pfb_feed_url(string $gtype, string $id = '', string $new = ''): string {
	return '/pfblockerng/pfblockerng_feed_edit.php?' . http_build_query(array_filter(['type' => $gtype, 'id' => $id, 'new' => $new], static fn(string $v): bool => $v !== ''));
}

/** The page that edits the group at $rowid, in its stored section. */
function pfb_group_url(string $gtype, int $rowid): string {
	return "/pfblockerng/pfblockerng_category_edit.php?type={$gtype}&rowid={$rowid}";
}

/** @param array<string, array<string, mixed>> $catalog pfb_catalog_feeds() */
function pfb_feed_kind(array $feed, array $catalog): string {
	return match (TRUE) {
		isset($feed['text'])                  => PFB_FEED_TYPED,
		isset($catalog[$feed['id'] ?? ''])    => PFB_FEED_CATALOG,
		($feed['catalog_feed'] ?? '') !== ''  => PFB_FEED_VARIANT,
		default                               => PFB_FEED_OWN,
	};
}

/**
 * A stored $feed as Core runs it (follow() in go/pfb_core/settings/catalog.go): one of the catalog has the catalog's script, and also its
 * address and use of a credential set, but for an address that the user fills in.
 */
function pfb_feed_now(array $feed, array $catalog): array {
	if (pfb_feed_kind($feed, $catalog) !== PFB_FEED_CATALOG) {
		return $feed;
	}
	$entry = $catalog[$feed['id']];
	$now = array_intersect_key(pfb_catalog_feed_row($entry), array_flip(['url', 'script_pre', ...PFB_FEED_CREDENTIAL_CELLS]));
	return str_contains($entry['url'], '_API_KEY_') ? array_intersect_key($now, ['script_pre' => '']) + array_diff_key($feed, ['script_pre' => ''])
		: $now + array_diff_key($feed, array_flip(['script_pre', ...PFB_FEED_CREDENTIAL_CELLS]));
}

/** $name if no one of $taken has it, else with the first number that makes it free. */
function pfb_feed_free_name(string $name, array $taken): string {
	$free = $name;
	for ($n = 2; in_array($free, $taken, TRUE); $n++) {
		$free = "{$name}_{$n}";
	}
	return $free;
}

/** The catalog's feed $entry as a new stored feed, checked as often as $cron says. @param list<string> $taken the names of the type's feeds */
function pfb_feed_of_catalog(array $entry, string $cron, array $taken): array {
	return ['id' => $entry['id'], 'name' => pfb_feed_free_name($entry['header'], $taken), 'format' => 'auto', 'state' => 'Enabled',
		'cron' => in_array($cron, PFB_CORE_FEED_CRON, TRUE) ? $cron : 'EveryDay']
		+ array_intersect_key(pfb_catalog_feed_row($entry), array_flip(['url', 'script_pre', ...PFB_FEED_CREDENTIAL_CELLS]));
}

/**
 * Where the feed $id is used.
 *
 * @param list<mixed> $groups the stored groups
 * @return array<int, array{name: string, on: bool}> by the group's place: its name, and whether the feed is on there and the group too
 */
function pfb_feed_uses(string $id, array $groups): array {
	$uses = [];
	foreach ($groups as $n => $group) {
		foreach (is_array($group) && is_array($group['item'] ?? NULL) ? $group['item'] : [] as $item) {
			if (is_array($item) && ($item['kind'] ?? '') === 'feed' && ($item['feed'] ?? '') === $id) {
				$uses[$n] = ['name' => (string) ($group['aliasname'] ?? ''), 'on' => ($item['state'] ?? '') !== 'Disabled' && ($group['action'] ?? 'Disabled') !== 'Disabled'];
			}
		}
	}
	return $uses;
}

/** Whether an entry of a group has the feed $id on, whatever the group's action: Core then needs its address. */
function pfb_feed_on(string $id, array $groups): bool {
	$items = array_merge([], ...array_map(static fn(mixed $g): array => is_array($g) && is_array($g['item'] ?? NULL) ? array_values($g['item']) : [], $groups));
	return array_filter($items, static fn(mixed $i): bool => is_array($i) && ($i['feed'] ?? '') === $id && ($i['state'] ?? '') !== 'Disabled') !== [];
}

/** @return list<string> why no group can have $feed (pfb_feed_now()) on: what its address or its credential set lacks */
function pfb_feed_use_errors(array $feed): array {
	if (isset($feed['text'])) {
		return [];
	}
	$url = is_string($feed['url'] ?? NULL) ? $feed['url'] : '';
	return match (TRUE) {
		$url === ''                          => [pfb_text('feed.error.no_address')],
		str_contains($url, '_API_KEY_')      => [pfb_text('feed.error.api_key')],
		default                              => pfb_feed_credential_errors(pfb_feed_posted_row(pfb_feed_source_columns($feed)
			+ ['format' => (string) ($feed['format'] ?? 'auto'), 'state' => 'Enabled'])),
	};
}

/** @return list<string> why a feed, a country or an AS number cannot be called $name */
function pfb_feed_name_errors(string $name): array {
	return match (TRUE) {
		$name === ''                                => [pfb_text('feed.error.no_name')],
		preg_match('/^[A-Za-z0-9_]+$/D', $name) !== 1 => [pfb_text('feed.error.name', ['name' => $name])],
		pfb_header_reserved_error($name) !== ''     => [pfb_text('feed.error.name_reserved', ['name' => $name])],
		default                                     => [],
	};
}

/** The Update Frequencies that a feed offers. A Custom Source looks its names up, so it has no `Never`. @return array<string, string> */
function pfb_feed_frequencies(bool $typed): array {
	$all = ['Never' => pfb_text('feed.frequency.never'), '01hour' => pfb_text('feed.frequency.hour')];
	foreach (['02hours', '03hours', '04hours', '06hours', '08hours', '12hours'] as $cron) {
		$all[$cron] = pfb_text('feed.frequency.hours', ['hours' => (string) (int) $cron]);
	}
	$all += ['EveryDay' => pfb_text('feed.frequency.day'), 'Weekly' => pfb_text('feed.frequency.week')];
	return $typed ? array_diff_key($all, ['Never' => '']) : $all;
}

/**
 * The posted feed editor as the feed to store. What makes a feed the catalog's (its address, format, pre-script and use of a credential set)
 * is not taken from the form for a feed that the catalog has: the page offers a version of the user's own for that.
 *
 * @param array<mixed> $post
 * @param array<string, mixed> $stored the feed as stored; for a new one, what says which kind it is: its ID, and `text` or `catalog_feed`
 * @param array{catalog: array<string, array<string, mixed>>, scripts: array{pre: array<string, string>, post: array<string, string>}, interfaces: list<string>, names: list<string>, on: bool} $with
 *   the catalog's feeds, the scripts and the interfaces to choose from, the names of the type's other feeds, and whether a group has it on
 * @return array{0: array<string, mixed>, 1: list<string>} the feed, and why it cannot be stored
 */
function pfb_feed_posted(array $post, string $gtype, array $stored, array $with): array {
	$text = static fn(string $key): string => pfb_sanitize_text(is_string($post[$key] ?? NULL) ? $post[$key] : '');
	$kind = pfb_feed_kind($stored, $with['catalog']);
	$typed = $kind === PFB_FEED_TYPED;
	$name = $text('name');
	$errors = pfb_feed_name_errors($name);
	if (in_array($name, $with['names'], TRUE)) {
		$errors[] = pfb_text('feed.error.name_taken', ['name' => $name]);
	}
	$feed = ['id' => $stored['id']] + ($kind === PFB_FEED_VARIANT ? ['catalog_feed' => $stored['catalog_feed']] : []) + ['name' => $name];
	$scripts = [];
	foreach (['pre', 'post'] as $when) {
		$script = $text("script_{$when}");
		if ($script !== '' && !isset($with['scripts'][$when][$script]) && !($when === 'pre' && $kind === PFB_FEED_CATALOG)) {
			$errors[] = pfb_text('feed.error.script', ['name' => $script]);
		}
		$scripts["script_{$when}"] = $script;
	}

	if ($typed) {
		$content = pfb_sanitize_text_area(is_string($post['text'] ?? NULL) ? $post['text'] : '');
		$feed += ['text' => base64_encode($content), 'state' => 'Enabled'];
	} else {
		$posted = pfb_feed_posted_row($post);
		$format = strtolower($posted['format']);
		$feed['format'] = $kind !== PFB_FEED_CATALOG && in_array($format, pfb_shared_feed_formats($gtype), TRUE) ? $format : 'auto';
		$url = pfb_feed_url_unescape(pfb_sanitize_text($posted['url']), $feed['format']);
		$source = ['url' => $url] + pfb_feed_credential_cells($posted);
		if ($kind === PFB_FEED_CATALOG) {
			$entry = $with['catalog'][$stored['id']];
			$scripts['script_pre'] = $entry['script'] ?? '';
			$fill_in = str_contains($entry['url'], '_API_KEY_');
			$source = $fill_in ? ['url' => $url] : pfb_feed_source_cells(pfb_catalog_feed_row($entry));
			if ($fill_in && pfb_catalog_feed_url($url, $entry['url']) !== $entry['url']) {
				$errors[] = pfb_text('feed.error.not_the_catalogs', ['address' => $entry['url']]);
			}
		} else {
			foreach (pfb_feed_credential_errors(['state' => 'Disabled'] + $posted) as $error) {
				$errors[] = $error;
			}
		}
		if (preg_match('/[\p{C}<>"]/u', $source['url']) !== 0) {
			$errors[] = pfb_text('feed.error.address_characters');
		} elseif ($source['url'] === '') {
			$errors[] = pfb_text('feed.error.no_address');
		} elseif (!str_contains($source['url'], '_API_KEY_') && ($kind !== PFB_FEED_CATALOG || $source['url'] !== ($entry['url'] ?? ''))) {
			$refusal = pfb_feed_url_core_refusal($source['url'], $feed['format']);
			if ($refusal !== NULL) {
				$errors[] = pfb_text('feed.error.address', ['reason' => $refusal]);
			}
		}
		$feed += $source + ['state' => in_array($text('state'), ['Enabled', 'Hold', 'Flex'], TRUE) ? $text('state') : 'Enabled'];
		$interface = $text('srcint');
		if ($interface !== '' && !in_array($interface, $with['interfaces'], TRUE) && $interface !== ($stored['srcint'] ?? '')) {
			$errors[] = pfb_text('feed.error.interface');
		}
		$feed['srcint'] = $interface;
		if ($errors === [] && $with['on']) {
			$errors = pfb_feed_use_errors($feed);
		}
	}
	$feed += $scripts;

	if (!$typed || $gtype !== 'dnsbl') {
		$cron = isset(pfb_feed_frequencies($typed)[$text('cron')]) ? $text('cron') : ($typed ? 'Weekly' : 'Never');
		$general = [];
		foreach (['pfb_schedule_weekday', 'pfb_schedule_hour', 'pfb_schedule_minute'] as $key) {
			$general[$key] = (string) PfbConfig::read("gen/{$key}");
		}
		$schedule = pfb_category_schedule_validate($post, $stored, $general, $cron, 'on', TRUE);
		$errors = [...$errors, ...$schedule['errors']];
		$feed += ['cron' => $cron] + $schedule['values'];
	}
	return [array_filter($feed, static fn(mixed $v, string $cell): bool => $v !== '' || in_array($cell, ['id', 'name', 'text'], TRUE), ARRAY_FILTER_USE_BOTH), array_values(array_unique($errors))];
}

/**
 * Why Core would refuse the $feeds and $groups of $gtype as a page is about to store them (its dry run, `ValidateSettings`), as plain texts;
 * [] when it accepts them or gives no verdict: then the page's own checks decide.
 *
 * @param list<mixed> $feeds the stored form
 * @param list<mixed> $groups the stored form
 * @return list<string>
 */
function pfb_feeds_faults(string $gtype, array $feeds, array $groups): array {
	$paths = ['installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] => $feeds, 'installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] => $groups];
	$was = array_map('config_get_path', array_combine(array_keys($paths), array_keys($paths)));
	foreach ($paths as $path => $value) {
		config_set_path("{$path}/config", $value);
	}
	$native = pfb_core_shared_feeds("feeds/{$gtype}", 'pfb_core_interface_addresses');
	foreach ($was as $path => $value) {
		if ($value === NULL) {
			config_del_path($path);
		} else {
			config_set_path($path, $value);
		}
	}
	$native = ['feeds' => array_values($native['feeds']), 'groups' => array_values(array_map(static fn(array $g): array => ['entries' => array_values($g['entries'])] + $g, $native['groups']))];
	$reply = pfb_core_call('ValidateSettings', ['changes' => ["feeds/{$gtype}" => $native]], NULL, PFB_CORE_VALIDATE_TIMEOUT);
	$error = $reply['body']['error'] ?? [];
	if ($reply['status'] !== 400 || ($error['code'] ?? NULL) !== 'invalid_argument') {
		return [];
	}
	$texts = [];
	foreach (is_array($error['fieldErrors'] ?? NULL) ? $error['fieldErrors'] : [] as $fault) {
		$param = static fn(string $key): string => is_scalar($fault['params'][$key] ?? NULL) ? (string) $fault['params'][$key] : '';
		$at = preg_match('/\b(feeds|groups)\[(\d+)\]/', (string) ($fault['field'] ?? ''), $m) === 1 ? (string) ($native[$m[1]][(int) $m[2]]['name'] ?? '') : '';
		$texts[] = ($at === '' ? '' : "{$at}: ") . match ($fault['code'] ?? '') {
			'typed_line'         => $gtype === 'dnsbl' ? pfb_text('feed.error.line_dnsbl', ['line' => $param('line'), 'value' => $param('value')])
				: pfb_text('feed.error.line', ['line' => $param('line'), 'value' => $param('value')]),
			'typed_other_family' => pfb_text('feed.error.line_family', ['line' => $param('line'), 'value' => $param('value')]),
			'typed_as_number'    => pfb_text('feed.error.line_asn', ['line' => $param('line'), 'value' => $param('value')]),
			'no_country_data'    => pfb_text('group.error.no_country_data', ['country' => $param('country')]),
			'unknown_country'    => pfb_text('group.error.country', ['country' => $param('country')]),
			default              => (string) ($fault['message'] ?? ''),
		};
	}
	return $texts ?: [(string) ($error['message'] ?? '')];
}

/** Store the $feeds and $groups of $gtype, after Core's check, in one write of config.xml named $done. @return list<string> why not, as plain texts */
function pfb_feeds_store(string $gtype, array $feeds, array $groups, string $done): array {
	$faults = pfb_feeds_faults($gtype, $feeds, $groups);
	if ($faults !== []) {
		return $faults;
	}
	config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . '/config', array_values($feeds));
	config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config', array_values($groups));
	if (pfb_dns_config_write_failed(write_config("pfBlockerNG: {$done}"))) {
		return [pfb_text('common.error.not_written')];
	}
	pfb_core_settings_changed(NULL, TRUE);
	pfb_mark_pending_changes();	// applies on the next Update, not on save
	return [];
}

/**
 * Save the posted feed editor. `id` names a stored feed; without one it is a new feed of the kind `new`, which joins the groups named in
 * `groups`. With `variant`, it becomes the user's own version of the feed `id`, which the groups in `groups` use from then on instead.
 *
 * @param array<mixed> $post
 * @return array{errors: list<string>, id: string, feed: array<string, mixed>} plain texts; the feed as posted, for the page to show again
 */
function pfb_feed_save(array $post, string $gtype): array {
	[$feeds, $groups] = [pfb_shared_feeds_stored("feeds/{$gtype}", 0), pfb_shared_feeds_stored("feeds/{$gtype}", 1)];
	$id = is_string($post['id'] ?? NULL) ? $post['id'] : '';
	$at = array_search($id, array_map(static fn(mixed $f): string => is_array($f) ? (string) ($f['id'] ?? '') : '', $feeds), TRUE);
	if ($id !== '' && $at === FALSE) {
		return ['errors' => [pfb_text('feed.error.gone')], 'id' => '', 'feed' => []];
	}
	$catalog = pfb_catalog_feeds($gtype);
	$variant = $at !== FALSE && isset($post['variant']) && pfb_feed_kind($feeds[$at], $catalog) === PFB_FEED_CATALOG;
	$stored = match (TRUE) {
		$variant       => ['id' => pfb_feed_id_new(), 'catalog_feed' => $id] + $feeds[$at],
		$at !== FALSE  => $feeds[$at],
		default        => ['id' => pfb_feed_id_new()] + (($post['new'] ?? '') === PFB_FEED_TYPED ? ['text' => ''] : []),
	};
	$chosen = array_values(array_filter(is_array($post['groups'] ?? NULL) ? $post['groups'] : [], 'is_string'));
	foreach ($at === FALSE || $variant ? $groups : [] as $n => $group) {
		if (!is_array($group) || !in_array($group['aliasname'] ?? '', $chosen, TRUE)) {
			continue;
		}
		$items = is_array($group['item'] ?? NULL) ? $group['item'] : [];
		if (!$variant) {
			$items[] = ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $stored['id']] + ($gtype === 'dnsbl' ? ['action' => 'Deny'] : []);
		}
		$groups[$n]['item'] = array_map(static fn(mixed $i): mixed => $variant && is_array($i) && ($i['feed'] ?? '') === $id ? array_merge($i, ['feed' => $stored['id']]) : $i, $items);
	}
	$others = array_filter($feeds, static fn(mixed $f, int $n): bool => is_array($f) && ($n !== $at || $variant), ARRAY_FILTER_USE_BOTH);
	[$feed, $errors] = pfb_feed_posted($post, $gtype, $stored, ['catalog' => $catalog, 'names' => array_column($others, 'name'), 'on' => pfb_feed_on($stored['id'], $groups),
		'scripts' => pfb_list_script_options($gtype === 'dnsbl' ? 'dnsbl' : 'ip', pfb_list_scripts_core(), ['row' => [$stored]]),
		'interfaces' => array_map('strval', array_keys(pfb_feed_interfaces()))]);
	foreach ($groups as $group) {	// Core leaves out the second of two entries that a group shows under one name
		foreach (is_array($group) && pfb_feed_uses($stored['id'], [$group]) !== [] ? $group['item'] : [] as $item) {
			if (in_array($item['kind'] ?? '', ['country', 'asn'], TRUE) && ($item['name'] ?? '') === $feed['name']) {
				$errors[] = pfb_text('feed.error.name_in_group', ['name' => $feed['name'], 'group' => (string) $group['aliasname']]);
			}
		}
	}
	if ($errors === []) {
		if ($at === FALSE || $variant) {
			$feeds[] = $feed;
		} else {
			$feeds[$at] = $feed;
		}
		$errors = pfb_feeds_store($gtype, $feeds, $groups, "Saved the feed [ {$feed['name']} ]");
	}
	return ['errors' => $errors, 'id' => $stored['id'], 'feed' => $feed];
}

/** Delete the stored feed $id, which no group may have. @return list<string> why not, as plain texts */
function pfb_feed_delete(string $gtype, string $id): array {
	[$feeds, $groups] = [pfb_shared_feeds_stored("feeds/{$gtype}", 0), pfb_shared_feeds_stored("feeds/{$gtype}", 1)];
	$found = array_filter($feeds, static fn(mixed $f): bool => is_array($f) && ($f['id'] ?? '') === $id);
	if ($found === []) {
		return [pfb_text('feed.error.gone')];
	}
	$name = (string) (reset($found)['name'] ?? '');
	$uses = pfb_feed_uses($id, $groups);
	if ($uses !== []) {
		return [pfb_text('feed.error.in_use', ['name' => $name, 'groups' => implode(', ', array_column($uses, 'name'))])];
	}
	return pfb_feeds_store($gtype, array_diff_key($feeds, $found), $groups, "Deleted the feed [ {$name} ]");
}

/** The interfaces that a feed can be downloaded through, by their real names. @return array<int|string, string> */
function pfb_feed_interfaces(): array {
	$interfaces = array_map('convert_friendly_interface_to_friendly_descr', get_configured_interface_list_by_realif());
	return $interfaces + ['lo0' => 'Localhost'];
}

/**
 * The providers of DNSBL Category by ID, each with its title and its categories: by code, the name and the description in $language, else in
 * English. Shallalist is discontinued.
 *
 * @return array<string, array{title: string, categories: array<string, array{name: string, info: string}>}>
 */
function pfb_category_providers(string $language = 'EN', string $files = __DIR__ . '/*_global_usage'): array {
	$providers = [];
	foreach (glob($files) ?: [] as $file) {
		$id = $title = $code = '';
		$texts = [];
		foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
			if (preg_match('/^(XML|TITLE|NAME|DESC)(?: ([A-Z]{2}))?:\s*(.*?)\s*$/D', $line, $m) !== 1) {
				continue;
			}
			[, $what, $in, $value] = $m;
			if ($what === 'XML') {
				$id = strtolower(preg_replace('/\W/', '', $value));
			} elseif ($what === 'TITLE') {
				$title = $value;
			} elseif ($in === '') {
				$code = $value;
				$texts[$code] = [];
			} else {
				$texts[$code][$what][$in] = html_entity_decode(strip_tags($value), ENT_QUOTES);
			}
		}
		if ($id !== '' && $title !== 'Shallalist') {
			$say = static fn(array $text, string $what): string => (string) (($text[$what][$language] ?? '') ?: ($text[$what]['EN'] ?? ''));
			$providers[$id] = ['title' => $title, 'categories' => []];
			foreach ($texts as $code => $text) {
				$providers[$id]['categories'][$code] = ['name' => $say($text, 'NAME') ?: (string) $code, 'info' => $say($text, 'DESC')];
			}
		}
	}
	return $providers;
}

/**
 * What the group editor offers for $term, the best first: the type's stored feeds, then the catalog's others, then countries, AS numbers and
 * categories. Each has the entry's `value`, `<kind>|<ref>`, the `name` it gets, and a `label` that says what it is.
 *
 * @return list<array{value: string, name: string, label: string}>
 */
function pfb_group_entry_search(string $gtype, string $term): array {
	$term = trim($term);
	$has = static fn(string ...$texts): bool => $term === '' || array_filter($texts, static fn(string $t): bool => mb_stripos($t, $term) !== FALSE) !== [];
	$found = $stored = [];
	$catalog = pfb_catalog_feeds($gtype);
	foreach (pfb_shared_feeds_stored("feeds/{$gtype}", 0) as $feed) {
		if (is_array($feed) && is_string($feed['id'] ?? NULL) && is_string($feed['name'] ?? NULL)) {
			$stored[$feed['id']] = TRUE;
			if ($has($feed['name'], isset($feed['text']) ? '' : (string) (pfb_feed_now($feed, $catalog)['url'] ?? ''))) {
				$found[] = ['value' => "feed|{$feed['id']}", 'name' => $feed['name'],
					'label' => isset($feed['text']) ? pfb_text('group.entry.source', ['name' => $feed['name']]) : pfb_text('group.entry.feed', ['name' => $feed['name']])];
			}
		}
	}
	foreach (array_diff_key($catalog, $stored) as $id => $feed) {
		if ($has($feed['header'], $feed['feed'] ?? '', $feed['url'])) {
			$found[] = ['value' => "feed|{$id}", 'name' => $feed['header'], 'label' => pfb_text('group.entry.catalog', ['name' => $feed['header']])];
		}
	}
	if ($gtype === 'dnsbl') {
		foreach (pfb_category_providers((string) config_get_path('installedpackages/pfblockerngblacklist/blacklist_lang', 'EN')) as $id => $provider) {
			foreach ($provider['categories'] as $code => $category) {
				if ($has($category['name'], "{$provider['title']}_{$code}", $category['info'])) {
					$found[] = ['value' => "category|{$id}/{$code}", 'name' => "{$provider['title']}_{$code}",
						'label' => pfb_text('group.entry.category', ['name' => $category['name'], 'provider' => $provider['title'], 'info' => $category['info']])];
				}
			}
		}
	} elseif ($term !== '') {
		foreach (explode(',', pfb_geoip_isos()) as $country) {
			if ($has($country) && preg_match('/^(\w+)\s*\[\s*(.*?)\s*\]$/Du', trim($country), $m) === 1) {
				$found[] = ['value' => "country|{$m[1]}", 'name' => $m[1], 'label' => pfb_text('group.entry.country', ['name' => $m[2], 'code' => $m[1]])];
			}
		}
		foreach (mb_strlen($term) > 2 ? pfb_asn_search($term) : [] as $asn) {
			if (preg_match('/^(AS\d+)\b\s*(.*)$/Du', trim($asn), $m) === 1) {
				$found[] = ['value' => "asn|{$m[1]}", 'name' => $m[1], 'label' => pfb_text('group.entry.asn', ['asn' => $m[1], 'name' => trim($m[2], "[] |\t")])];
			}
		}
	}
	return array_slice($found, 0, 100);
}

/**
 * The entries of the posted group editor, in the posted order: `entry-<n>` is `<kind>|<ref>`, beside `state-<n>`, for DNSBL `action-<n>`, and
 * for a country and an AS number `name-<n>` and their scripts. A feed of the catalog that is not stored yet becomes a stored one.
 *
 * @param array<mixed> $post
 * @param list<mixed> $items the group's stored entries, whose other cells stay
 * @param list<mixed> $feeds the type's stored feeds
 * @param array{pre: array<string, string>, post: array<string, string>} $scripts the scripts to choose from
 * @param string $cron how often a feed that is new here is checked
 * @return array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>, 2: list<string>} the entries; the feeds, with the new ones; plain texts
 */
function pfb_group_entries_posted(array $post, string $gtype, array $items, array $feeds, array $scripts, string $cron = 'EveryDay'): array {
	global $pfb;

	$text = static fn(string $key): string => pfb_sanitize_text(is_string($post[$key] ?? NULL) ? $post[$key] : '');
	$catalog = pfb_catalog_feeds($gtype);
	$by_id = array_column(array_filter($feeds, 'is_array'), NULL, 'id');
	$was = [];
	foreach (array_filter($items, 'is_array') as $item) {
		$was[($item['kind'] ?? '') . '|' . pfb_entry_ref($item)] ??= $item;
	}
	$made = $names = $errors = [];
	foreach (array_keys($post) as $key) {
		if (preg_match('/^entry-(\d+)$/D', (string) $key, $m) !== 1) {
			continue;
		}
		$n = $m[1];
		$value = $text("entry-{$n}");
		[$kind, $ref] = array_pad(explode('|', $value, 2), 2, '');
		$kinds = $gtype === 'dnsbl' ? ['feed', 'category'] : ['feed', 'country', 'asn'];
		if (!in_array($kind, $kinds, TRUE) || preg_match(PFB_ENTRY_REFS[$kind], $ref) !== 1) {
			$errors[] = pfb_text('group.error.entry', ['entry' => $value]);
			continue;
		}
		if (isset($made[$value])) {
			continue;	// the same thing twice says nothing more
		}
		$on = $text("state-{$n}") !== 'Disabled';
		$item = ['state' => $on ? 'Enabled' : 'Disabled'] + ($gtype === 'dnsbl' ? ['action' => $text("action-{$n}") === 'Permit' ? 'Permit' : 'Deny'] : []);
		$name = '';
		if ($kind === 'feed') {
			if (!isset($by_id[$ref]) && isset($catalog[$ref])) {
				$by_id[$ref] = $feeds[] = pfb_feed_of_catalog($catalog[$ref], $cron, array_column($by_id, 'name'));
			}
			$feed = $by_id[$ref] ?? NULL;
			if ($feed === NULL) {
				$errors[] = pfb_text('group.error.feed_gone');
				continue;
			}
			$name = (string) ($feed['name'] ?? '');
			foreach ($on ? pfb_feed_use_errors(pfb_feed_now($feed, $catalog)) : [] as $error) {
				$errors[] = "{$name}: {$error}";
			}
			$item += ['feed' => $ref];
		} elseif ($kind === 'category') {
			[$provider, $category] = explode('/', $ref, 2);
			$providers ??= pfb_category_providers();
			if (!isset($was[$value]) && !isset($providers[$provider]['categories'][$category])) {
				$errors[] = pfb_text('group.error.category', ['category' => $ref]);
			}
			$item += ['provider' => $provider, 'category' => $category];
		} else {
			$name = $text("name-{$n}") ?: $ref;
			$errors = [...$errors, ...pfb_feed_name_errors($name)];
			$item += [$kind === 'country' ? 'code' : 'asn' => $ref, 'name' => $name];
			foreach (['pre', 'post'] as $when) {
				$script = $text("script_{$when}-{$n}");
				if ($script !== '' && !isset($scripts[$when][$script])) {
					$errors[] = pfb_text('feed.error.script', ['name' => $script]);
				}
				$item["script_{$when}"] = $script;
			}
			$notice = $on && $kind === 'country' ? pfb_maxmind_credential_notice((string) ($pfb['maxmind_key'] ?? ''), (string) ($pfb['maxmind_account'] ?? '')) : '';
			if ($notice !== '' && !in_array($notice, $errors, TRUE)) {
				$errors[] = $notice;
			}
		}
		if ($name !== '' && isset($names[$name])) {
			$errors[] = pfb_text('group.error.name_twice', ['name' => $name]);
		}
		$names[$name] = TRUE;
		$made[$value] = array_filter(['kind' => $kind] + $item + ($was[$value] ?? []), static fn(mixed $v): bool => $v !== '');
	}
	return [array_values($made), $feeds, array_values(array_unique($errors))];
}

/** Why a DNSBL group cannot be called $name: DNSBL Category gives a provider's title to the group it makes of an older configuration (issue #6102). '' when it can. */
function pfb_dnsbl_group_name_reserved_error(string $name): string {
	return in_array($name, array_map(static fn(array $p): string => preg_replace('/\W/', '', $p['title']), pfb_category_providers()), TRUE)
		? pfb_text('group.error.name_provider', ['name' => $name]) : '';
}

/** @return array<int, string> links to the groups of $uses (pfb_feed_uses()) */
function pfb_feed_use_links(string $gtype, array $uses): array {
	$links = [];
	foreach ($uses as $rowid => $use) {
		$links[$rowid] = '<a href="' . htmlspecialchars(pfb_group_url($gtype, $rowid)) . '">' . htmlspecialchars($use['name']) . '</a>'
			. ($use['on'] ? '' : ' <span class="text-danger">(' . pfb_text_html('common.off') . ')</span>');
	}
	return $links;
}

/** An address as a link when it is one of the web, else as text. */
function pfb_feed_address_html(string $url): string {
	$html = htmlspecialchars($url, ENT_QUOTES | ENT_SUBSTITUTE);
	return preg_match('~^https?://~i', $url) === 1 ? "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"{$html}\">{$html}</a>" : $html;
}

/** The Feeds page's rows of the stored feeds of $gtype: what each is, where it is used, and its two actions. */
function pfb_feeds_rows_html(string $gtype): string {
	$catalog = pfb_catalog_feeds($gtype);
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	$feeds = array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), static fn(mixed $f): bool => is_array($f) && is_string($f['id'] ?? NULL));
	usort($feeds, static fn(array $a, array $b): int => strnatcasecmp((string) ($a['name'] ?? ''), (string) ($b['name'] ?? '')));
	$html = '';
	foreach ($feeds as $feed) {
		$feed = pfb_feed_now($feed, $catalog);
		$kind = pfb_feed_kind($feed, $catalog);
		$name = htmlspecialchars((string) ($feed['name'] ?? ''));
		$uses = pfb_feed_uses($feed['id'], $groups);
		$kinds = [PFB_FEED_TYPED => pfb_text_html('feeds.kind.typed'), PFB_FEED_CATALOG => pfb_text_html('feeds.kind.catalog'),
			PFB_FEED_VARIANT => pfb_text_html('feeds.kind.variant'), PFB_FEED_OWN => pfb_text_html('feeds.kind.own')];
		$frequency = $kind === PFB_FEED_TYPED && $gtype === 'dnsbl' ? '' : pfb_feed_frequencies(FALSE)[$feed['cron'] ?? ''] ?? pfb_text('feed.frequency.never');
		$state = match ($feed['state'] ?? '') { 'Hold' => ' (' . pfb_text_html('feed.state.hold') . ')', 'Flex' => ' (' . pfb_text_html('feed.state.flex') . ')', default => '' };
		$delete = $uses !== [] ? '' : ' <button type="submit" name="delete" value="' . htmlspecialchars($feed['id']) . '" class="btn btn-xs btn-danger" aria-label="'
			. pfb_text_html('feeds.delete.label', ['name' => (string) ($feed['name'] ?? '')]) . '"><i class="fa-solid fa-trash-can icon-embed-btn no-confirm" aria-hidden="true"></i>' . gettext('Delete') . '</button>';
		$html .= "<tr><td><a href=\"" . htmlspecialchars(pfb_feed_url($gtype, $feed['id'])) . "\">{$name}</a></td><td>{$kinds[$kind]}</td><td class=\"pfb-address\">"
			. ($kind === PFB_FEED_TYPED ? '' : pfb_feed_address_html((string) ($feed['url'] ?? ''))) . '</td><td>' . htmlspecialchars($frequency) . "{$state}</td><td>"
			. (implode(', ', pfb_feed_use_links($gtype, $uses)) ?: pfb_text_html('feeds.unused')) . '</td><td><a class="btn btn-xs btn-info" href="'
			. htmlspecialchars(pfb_feed_url($gtype, $feed['id'])) . '" aria-label="' . pfb_text_html('feeds.edit.label', ['name' => (string) ($feed['name'] ?? '')])
			. '"><i class="fa-solid fa-pencil icon-embed-btn" aria-hidden="true"></i>' . gettext('Edit') . "</a>{$delete}</td></tr>\n";
	}
	return $html === '' ? '<tr><td colspan="6">' . pfb_text_html('feeds.none') . '</td></tr>' : $html;
}

/** The link that opens the group editor with a feed of the catalog, or with all of a catalog group, $what (`add` or `addgroup`), added. */
function pfb_feeds_add_html(string $gtype, string $what, string $ref, string $label): string {
	return '<a class="btn btn-xs btn-success" href="' . htmlspecialchars('/pfblockerng/pfblockerng_category_edit.php?' . http_build_query(['type' => $gtype, 'act' => $what, 'atype' => $ref]))
		. "\" aria-label=\"{$label}\" title=\"{$label}\"><i class=\"fa-solid fa-plus\" aria-hidden=\"true\"></i></a>";
}

/**
 * The Feeds page's rows of the catalog: each group of $info (convert_feeds_json()) with its feeds and their alternatives, and which stored groups
 * have them, by ID alone.
 */
function pfb_feeds_catalog_rows_html(string $gtype, array $info): string {
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	$names = array_column(array_filter($groups, 'is_array'), 'aliasname');
	$icon = static fn(string $class, string $title): string => "&emsp;<i class=\"{$class}\" title=\"" . htmlspecialchars($title) . '"></i>';
	$link = static fn(string $url, string $class, string $title): string => '&emsp;<a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($url) . "\" title=\"{$title}\"><i class=\"{$class}\"></i></a>";
	$html = '';
	foreach ($info as $aliasname => $data) {
		$aliasname = (string) $aliasname;
		$rowid = array_search($aliasname, $names, TRUE);
		$html .= '<tr class="active"><th colspan="2">' . htmlspecialchars($aliasname) . (($data['info'] ?? '') === '' ? '' : $icon('fa-solid fa-info-circle', $data['info']))
			. (($data['action'] ?? '') === 'permit' ? '&emsp;<span class="label label-success">' . pfb_text_html('feeds.catalog.permit') . '</span>' : '')
			. '</th><td>' . ($rowid === FALSE ? '' : implode(pfb_feed_use_links($gtype, [$rowid => ['name' => $aliasname, 'on' => ($groups[$rowid]['action'] ?? 'Disabled') !== 'Disabled']])))
			. '</td><td>' . ($rowid === FALSE ? pfb_feeds_add_html($gtype, 'addgroup', $aliasname, pfb_text_html('feeds.catalog.add_group', ['name' => $aliasname])) : '') . "</td></tr>\n";
		foreach ($data['feeds'] ?? [] as $feed) {
			foreach ([$feed, ...array_values($feed['alternate'] ?? [])] as $n => $one) {
				$notes = array_filter([$one['info'] ?? '', ($one['script'] ?? '') === '' ? '' : pfb_text('feeds.catalog.script', ['name' => $one['script']])]);
				$html .= '<tr><td>' . ($n === 0 ? '<a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($feed['website'] ?? '') . '">' . htmlspecialchars($feed['feed'] ?? '') . '</a>'
						: '&emsp;' . pfb_text_html('feeds.catalog.alternative'))
					. ($notes === [] ? '' : $icon('fa-solid fa-info-circle', implode(' ', $notes)))
					. (isset($one['status']) ? $icon('fa-solid fa-bug text-danger', pfb_text('feeds.catalog.status', ['status' => strtolower($one['status'])])) : '')
					. (isset($one['donate']) ? $link($one['donate'], 'fa-solid fa-cart-plus', pfb_text_html('feeds.catalog.donate')) : '')
					. (($one['register'] ?? '') === '' ? '' : $link($one['register'], 'fa-solid fa-right-to-bracket', pfb_text_html('feeds.catalog.register')))
					. '</td><td><a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($one['url']) . '">' . htmlspecialchars($one['header']) . '</a></td><td>'
					. implode(', ', pfb_feed_use_links($gtype, pfb_feed_uses($one['id'], $groups))) . '</td><td>'
					. pfb_feeds_add_html($gtype, 'add', $one['id'], pfb_text_html('feeds.catalog.add', ['name' => $one['header']])) . "</td></tr>\n";
			}
		}
	}
	return $html === '' ? '<tr><td colspan="4">' . pfb_text_html('feeds.catalog.none') . '</td></tr>' : $html;
}

/**
 * Store the posted names, `feed_<name in lower case>`, of the catalog's groups $names (their own name => the one they have here).
 *
 * @return list<string> why not, as plain texts
 */
function pfb_feeds_group_names_save(array $post, string $gtype, array $names): array {
	$errors = $new = [];
	foreach (array_keys($names) as $name) {
		$key = 'feed_' . strtolower((string) $name);
		if (!isset($post[$key])) {
			continue;	// issue #5692: the page was drawn from another catalog, without this group; its stored name stays
		}
		$value = is_string($post[$key]) ? $post[$key] : ' ';
		if (preg_match('/\W/', $value) === 1) {
			$errors[] = pfb_text('feeds.names.error', ['name' => (string) $name]);
		} elseif ($gtype !== 'dnsbl' && strlen($value) > 24) {
			$errors[] = pfb_text('feeds.names.error.length', ['name' => (string) $name]);
		}
		$new[$key] = $value;
	}
	if ($errors !== [] || $new === []) {
		return $errors;
	}
	foreach ($new as $key => $value) {
		// foreign key: pfblockerngglobal/feed_* are dynamic alias-name keys, not in registry
		config_set_path("installedpackages/pfblockerngglobal/{$key}", $value);
	}
	return pfb_dns_config_write_failed(write_config('[pfBlockerNG] save Feed settings')) ? [pfb_text('common.error.not_written')] : [];
}
