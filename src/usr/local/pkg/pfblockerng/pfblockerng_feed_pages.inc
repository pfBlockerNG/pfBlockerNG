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

/** @return list<string> the rows of mirrors of the posted form, in order, the empty ones too */
function pfb_feed_posted_mirrors(array $post): array {
	return array_values(array_filter($post, static fn(mixed $value, int|string $key): bool => is_string($value) && str_starts_with((string) $key, 'mirror-'), ARRAY_FILTER_USE_BOTH));
}

/** @return list<string> the mirror addresses of a stored feed, in order */
function pfb_feed_mirrors(array $feed): array {
	$items = is_array($feed['mirrors']['item'] ?? NULL) ? $feed['mirrors']['item'] : [];
	return array_values(array_filter($items, static fn(mixed $v): bool => is_string($v) && $v !== ''));
}

/**
 * A stored $feed as Core runs it (follow() in go/pfb_core/settings/catalog.go): one of the catalog has the catalog's script, and also its
 * address, mirrors and use of a credential set, but for an address that the user fills in.
 */
function pfb_feed_now(array $feed, array $catalog): array {
	if (pfb_feed_kind($feed, $catalog) !== PFB_FEED_CATALOG) {
		return $feed;
	}
	$entry = $catalog[$feed['id']];
	$now = pfb_catalog_feed_row($entry);
	return str_contains($entry['url'], '_API_KEY_') ? array_intersect_key($now, ['script_pre' => '']) + array_diff_key($feed, ['script_pre' => ''])
		: $now + array_diff_key($feed, array_flip(['script_pre', 'mirrors', ...PFB_FEED_CREDENTIAL_CELLS]));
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
		+ pfb_catalog_feed_row($entry);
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

/** Core names a DNSBL resource `dnsbl/feed-<name>`, 128 characters at most, and a new name may still get a number (pfb_feed_free_name()). */
const PFB_FEED_NAME_MAX = 100;

/** @return list<string> why a feed, a country or an AS number cannot be called $name */
function pfb_feed_name_errors(string $name): array {
	return match (TRUE) {
		$name === ''                                => [pfb_text('feed.error.no_name')],
		preg_match('/^[A-Za-z0-9_]+$/D', $name) !== 1 => [pfb_text('feed.error.name', ['name' => $name])],
		$name === '0' || strlen($name) > PFB_FEED_NAME_MAX => [pfb_text('feed.error.name_length', ['count' => (string) PFB_FEED_NAME_MAX])],
		pfb_header_reserved_error($name) !== ''     => [pfb_text('feed.error.name_reserved', ['name' => $name])],
		default                                     => [],
	};
}

/** What a Custom List of DNSBL can hold. @return array<string, string> */
function pfb_feed_contents(): array {
	return ['domains' => pfb_text('feed.content.domains'), 'regex' => pfb_text('feed.content.regex'), 'tlds' => pfb_text('feed.content.tlds')];
}

/** What to type in a Custom List of $gtype, as HTML: in DNSBL one text for each content, of which the page's script shows that of the chosen one. $elsewhere says where a country or an AS number goes instead. */
function pfb_feed_text_help(string $gtype, string $elsewhere = ''): string {
	$comment = pfb_text_html('feed.text.help.comment');
	if ($gtype !== 'dnsbl') {
		return ($gtype === 'ipv4' ? pfb_text_html('feed.text.help.ipv4') : pfb_text_html('feed.text.help.ipv6')) . "<br />{$comment} " . ($elsewhere ?: pfb_text_html('feed.text.help.asn'));
	}
	$list = static fn(string ...$items): string => '<ul><li>' . implode('</li><li>', $items) . '</li></ul>';
	return '<div data-content="domains">' . pfb_text_html('feed.text.help.dnsbl') . " {$comment}<div class=\"infoblock\">"
		. $list(pfb_text_html('feed.text.help.dnsbl.adblock'), pfb_text_html('feed.text.help.dnsbl.regex'), pfb_text_html('feed.text.help.dnsbl.psl'), pfb_text_html('feed.text.help.dnsbl.tlds'), pfb_text_html('feed.text.help.dnsbl.wildcard'), pfb_text_html('feed.text.help.dnsbl.header'))
		. '</div></div><div data-content="regex">' . pfb_text_html('feed.text.help.regex', [],
			['link' => '<a target="_blank" rel="noopener noreferrer" href="https://github.com/google/re2/wiki/Syntax">' . pfb_text_html('feed.text.help.regex.link') . '</a>']) . " {$comment}<div class=\"infoblock\">"
		. $list(pfb_text_html('feed.text.help.regex.lookaround'), pfb_text_html('feed.text.help.regex.name'), pfb_text_html('feed.text.help.regex.limits')
			. $list(pfb_text_html('feed.text.help.regex.limits.bytes'), pfb_text_html('feed.text.help.regex.limits.instructions'), pfb_text_html('feed.text.help.regex.limits.ranges'), pfb_text_html('feed.text.help.regex.limits.escapes'), pfb_text_html('feed.text.help.regex.limits.case')))
		. '</div></div><div data-content="tlds">' . pfb_text_html('feed.text.help.tlds') . " {$comment}</div>";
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
		if ($gtype === 'dnsbl' && in_array($post['contentkind'] ?? NULL, PFB_FEED_CONTENTS, TRUE)) {
			$feed['content'] = $post['contentkind'];
		}
	} else {
		$posted = pfb_feed_posted_row($post);
		if ($posted['credential'] === '') {	// the page hides them then, whatever they hold
			$posted = array_fill_keys(PFB_FEED_CREDENTIAL_CELLS, '') + $posted;
		}
		$format = strtolower($posted['format']);
		$feed['format'] = $kind !== PFB_FEED_CATALOG && in_array($format, pfb_shared_feed_formats($gtype), TRUE) ? $format : 'auto';
		$url = pfb_feed_url_unescape(pfb_sanitize_text($posted['url']), $feed['format']);
		$source = ['url' => $url] + pfb_feed_credential_cells($posted);
		if ($kind === PFB_FEED_CATALOG) {
			$entry = $with['catalog'][$stored['id']];
			$scripts['script_pre'] = $entry['script'] ?? '';
			$fill_in = str_contains($entry['url'], '_API_KEY_');
			$source = $fill_in ? ['url' => $url] : array_diff_key(pfb_catalog_feed_row($entry), ['script_pre' => '']);
			if ($fill_in && pfb_catalog_feed_url($url, $entry['url']) !== $entry['url']) {
				$errors[] = pfb_text('feed.error.not_the_catalogs', ['address' => $entry['url']]);
			}
		} else {
			foreach (pfb_feed_credential_errors(['state' => 'Disabled'] + $posted) as $error) {
				$errors[] = $error;
			}
			$mirrors = array_map(static fn(string $mirror): string => pfb_feed_url_unescape(pfb_sanitize_text($mirror), $feed['format']), pfb_feed_posted_mirrors($post));
			$mirrors = array_values(array_filter($mirrors, static fn(string $mirror): bool => $mirror !== ''));
			if ($mirrors !== []) {
				[$address, $login] = pfb_core_feed_url_read($source['url'], $feed['format']);
				if ($login !== '' || ($source['credential'] ?? '') !== '') {
					$errors[] = pfb_text('feed.mirrors.credentials');
				}
				$seen = [$address => TRUE];	// as Core reads them, which refuses a feed with an address twice
				foreach ($mirrors as $mirror) {
					if (preg_match('/[\p{C}<>"]/u', $mirror) !== 0) {
						$errors[] = pfb_text('feed.error.mirror_characters');
						continue;
					}
					[$address, $login] = pfb_core_feed_url_read($mirror, $feed['format']);
					if ($login !== '') {
						$errors[] = pfb_text('feed.mirrors.credentials');
						continue;
					}
					if (isset($seen[$address])) {
						$errors[] = pfb_text('feed.error.mirror_duplicate', ['address' => $mirror]);
						continue;
					}
					$seen[$address] = TRUE;
					$refusal = pfb_feed_url_core_refusal($mirror, $feed['format']);
					if ($refusal !== NULL) {
						$errors[] = pfb_text('feed.error.mirror', ['address' => $mirror, 'reason' => $refusal]);
					}
				}
				$source['mirrors'] = ['item' => $mirrors];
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
		$feed += $source + ['state' => $text('state') === 'Hold' ? 'Hold' : 'Enabled'];
		foreach (PFB_FEED_TLS_CELLS as $cell) {
			$feed[$cell] = $text($cell) === 'on' ? 'on' : '';
			if ($feed[$cell] === 'on' && ($feed['credential'] ?? '') !== '') {
				$errors[] = pfb_text('feed.tls.credential_set');
			}
		}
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
		$schedule = pfb_category_schedule_validate($post, $stored, $general, $cron);
		$errors = [...$errors, ...$schedule['errors']];
		$feed += ['cron' => $cron] + $schedule['values'];
	}
	return [array_filter($feed, static fn(mixed $v, string $cell): bool => $v !== '' || in_array($cell, ['id', 'name', 'text'], TRUE), ARRAY_FILTER_USE_BOTH), array_values(array_unique($errors))];
}

/**
 * Why Core would refuse the $feeds and $groups of $gtype as a page is about to store them (its dry run, `ValidateSettings`), [] when it
 * accepts them. No verdict is a refusal too: the page cannot tell a wrong line itself (issue #6793).
 *
 * @param list<mixed> $feeds the stored form
 * @param list<mixed> $groups the stored form
 * @param array<string, array<string, mixed>> $more what else changes in the same write, as Core has it
 * @param int $timeout seconds to wait for Core, which takes some for a list of several MiB
 * @return list<array{of: array<string, mixed>, line: int, text: string}> the feed or group that each fault is of, as Core has it, and [] for none of them;
 *   the line of its text, 0 for none; and the fault as plain text
 */
function pfb_feeds_refusals(string $gtype, array $feeds, array $groups, array $more = [], int $timeout = 30): array {
	$paths = ['installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] => $feeds, 'installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] => $groups];
	$was = array_map('config_get_path', array_combine(array_keys($paths), array_keys($paths)));
	foreach ($paths as $path => $value) {
		config_set_path("{$path}/config", $value);
	}
	$native = pfb_core_shared_feeds("feeds/{$gtype}", 'pfb_core_interface_addresses', TRUE);
	foreach ($was as $path => $value) {
		if ($value === NULL) {
			config_del_path($path);
		} else {
			config_set_path($path, $value);
		}
	}
	$native = ['feeds' => array_values($native['feeds']), 'groups' => array_values(array_map(static fn(array $g): array => ['entries' => array_values($g['entries'])] + $g, $native['groups']))];
	$reply = pfb_core_call('ValidateSettings', ['changes' => ["feeds/{$gtype}" => $native] + $more], NULL, $timeout);
	$why = pfb_core_failure_text($reply);
	if ($why === NULL) {
		return [];
	}
	$error = $reply['body']['error'] ?? [];
	if (($error['code'] ?? NULL) !== 'invalid_argument') {
		$text = ($error['code'] ?? NULL) === 'payload_too_large' ? pfb_text('feed.error.too_large') : pfb_text('feed.error.unchecked', ['reason' => $why]);
		return [['of' => [], 'line' => 0, 'text' => $text]];
	}
	$told = [];
	foreach (is_array($error['fieldErrors'] ?? NULL) ? $error['fieldErrors'] : [] as $fault) {
		$param = static fn(string $key): string => is_scalar($fault['params'][$key] ?? NULL) ? (string) $fault['params'][$key] : '';
		$of = preg_match('/\b(feeds|groups)\[(\d+)\]/', (string) ($fault['field'] ?? ''), $m) === 1 ? $native[$m[1]][(int) $m[2]] ?? [] : [];
		$told[] = ['of' => $of, 'line' => (int) $param('line'), 'text' => match ($fault['code'] ?? '') {
			'typed_line'         => match ($of['content'] ?? '') {
				'regex'   => pfb_text('feed.error.line_regex', ['line' => $param('line'), 'value' => $param('value')]),
				'tlds'    => pfb_text('feed.error.line_tld', ['line' => $param('line'), 'value' => $param('value')]),
				'domains' => pfb_text('feed.error.line_dnsbl', ['line' => $param('line'), 'value' => $param('value')]),
				default   => pfb_text('feed.error.line', ['line' => $param('line'), 'value' => $param('value')]),
			},
			'typed_regex'        => pfb_text('feed.error.regex', ['line' => $param('line'), 'reason' => $param('detail')]),
			'typed_regex_too_long' => pfb_text('feed.error.regex_length', ['line' => $param('line'), 'count' => $param('max')]),
			'typed_other_family' => pfb_text('feed.error.line_family', ['line' => $param('line'), 'value' => $param('value')]),
			'typed_exempt_size'  => pfb_text('feed.error.line_exempt_size', ['line' => $param('line'), 'value' => $param('value'), 'min' => $param('min'), 'max' => $param('max')]),
			'typed_as_number'    => pfb_text('feed.error.line_asn', ['line' => $param('line'), 'value' => $param('value')]),
			'no_aaaa_line'       => pfb_text('feed.error.line_no_aaaa', ['line' => $param('line'), 'value' => $param('value')]),
			default              => pfb_core_reason_text((array) $fault),
		}];
	}
	return $told ?: [['of' => [], 'line' => 0, 'text' => (string) ($error['message'] ?? '')]];
}

/** pfb_feeds_refusals() as the texts that a page shows, each after the name of its feed or group. @return list<string> */
function pfb_feeds_faults(string $gtype, array $feeds, array $groups, array $more = []): array {
	return array_map(static fn(array $r): string => (($r['of']['name'] ?? '') === '' ? '' : "{$r['of']['name']}: ") . $r['text'], pfb_feeds_refusals($gtype, $feeds, $groups, $more));
}

/** Store the $feeds and $groups of $gtype, after Core's check, in one write of config.xml named $done. @return list<string> why not, as plain texts */
function pfb_feeds_store(string $gtype, array $feeds, array $groups, string $done): array {
	return pfb_feeds_faults($gtype, $feeds, $groups) ?: pfb_feeds_write($gtype, $feeds, $groups, $done);
}

/** pfb_feeds_store() without Core's check. */
function pfb_feeds_write(string $gtype, array $feeds, array $groups, string $done): array {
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
 * The feed that the posted editor is of. `id` names a stored feed; without one it is a new feed of the kind `new`, which joins the groups named in
 * `groups`: in a DNSBL group with the action that all its entries have, if it can have that, else on Deny.
 * With `variant`, it becomes the user's own version of the feed `id`, which the groups in `groups` use from then on instead.
 *
 * @param array<mixed> $post
 * @return ?array{feeds: list<mixed>, groups: list<mixed>, at: int, stored: array<string, mixed>} the stored feeds,
 *   the groups with the feed in them, the place of the feed among the feeds, and the feed as stored, or as what it starts from; NULL when it is gone
 */
function pfb_feed_edited(array $post, string $gtype): ?array {
	[$feeds, $groups] = [pfb_shared_feeds_stored("feeds/{$gtype}", 0), pfb_shared_feeds_stored("feeds/{$gtype}", 1)];
	$id = is_string($post['id'] ?? NULL) ? $post['id'] : '';
	$at = array_search($id, array_map(static fn(mixed $f): string => is_array($f) ? (string) ($f['id'] ?? '') : '', $feeds), TRUE);
	if ($id !== '' && $at === FALSE) {
		return NULL;
	}
	$variant = $at !== FALSE && isset($post['variant']) && pfb_feed_kind($feeds[$at], pfb_catalog_feeds($gtype)) === PFB_FEED_CATALOG;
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
			$actions = array_unique(array_map('pfb_entry_action', $items));	// issue #6571: a feed in a group that only allows must not block
			$action = count($actions) === 1 && ($actions[0] !== 'NoAAAA' || pfb_feed_takes_no_aaaa(['content' => $post['contentkind'] ?? ''] + $stored)) ? $actions[0] : 'Deny';
			$items[] = ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $stored['id']] + ($gtype === 'dnsbl' ? ['action' => $action] : []);
		}
		$groups[$n]['item'] = array_map(static fn(mixed $i): mixed => $variant && is_array($i) && ($i['feed'] ?? '') === $id ? array_merge($i, ['feed' => $stored['id']]) : $i, $items);
	}
	return ['feeds' => $feeds, 'groups' => $groups, 'at' => $at === FALSE || $variant ? count($feeds) : $at, 'stored' => $stored];
}

/**
 * Save the posted feed editor (pfb_feed_edited()).
 *
 * @param array<mixed> $post
 * @return array{errors: list<string>, id: string, feed: array<string, mixed>} plain texts; the feed as posted, for the page to show again
 */
function pfb_feed_save(array $post, string $gtype): array {
	$edited = pfb_feed_edited($post, $gtype);
	if ($edited === NULL) {
		return ['errors' => [pfb_text('feed.error.gone')], 'id' => '', 'feed' => []];
	}
	['feeds' => $feeds, 'groups' => $groups, 'at' => $at, 'stored' => $stored] = $edited;
	$others = array_filter($feeds, static fn(mixed $f, int $n): bool => is_array($f) && $n !== $at, ARRAY_FILTER_USE_BOTH);
	[$feed, $errors] = pfb_feed_posted($post, $gtype, $stored, ['catalog' => pfb_catalog_feeds($gtype), 'names' => array_column($others, 'name'), 'on' => pfb_feed_on($stored['id'], $groups),
		'scripts' => pfb_list_script_options($gtype === 'dnsbl' ? 'dnsbl' : 'ip', pfb_list_scripts_core(), [$stored]),
		'interfaces' => array_map('strval', array_keys(pfb_feed_interfaces()))]);
	foreach ($groups as $group) {	// Core leaves out the second of two entries that a group shows under one name
		foreach (is_array($group) && pfb_feed_uses($stored['id'], [$group]) !== [] ? $group['item'] : [] as $item) {
			if (in_array($item['kind'] ?? '', ['country', 'asn'], TRUE) && ($item['name'] ?? '') === $feed['name']) {
				$errors[] = pfb_text('feed.error.name_in_group', ['name' => $feed['name'], 'group' => (string) $group['aliasname']]);
			}
		}
	}
	if ($errors === []) {
		$feeds[$at] = $feed;
		$errors = pfb_feeds_store($gtype, $feeds, $groups, "Saved the feed [ {$feed['name']} ]");
	}
	return ['errors' => $errors, 'id' => $stored['id'], 'feed' => $feed];
}

/**
 * The wrong lines of the Custom List in the posted editor, as its save would tell them (issue #6760). Only the text counts, not what else the form lacks yet.
 *
 * @param array<mixed> $post
 * @return list<array{line: int, message: string, severity: string}>
 */
function pfb_feed_text_diagnostics(array $post): array {
	$gtype = is_string($post['type'] ?? NULL) ? $post['type'] : '';
	$edited = isset(PFB_FEEDS_SECTIONS[$gtype]) ? pfb_feed_edited($post, $gtype) : NULL;
	if (!isset($edited['stored']['text'])) {
		return [];
	}
	['feeds' => $feeds, 'groups' => $groups, 'at' => $at, 'stored' => $stored] = $edited;
	$name = $stored['name'] ?? str_replace('-', '_', $stored['id']);	// a name that no feed and no entry of a group has
	[$feeds[$at]] = pfb_feed_posted(['name' => $name] + $post, $gtype, $stored, ['catalog' => [], 'names' => [], 'on' => FALSE, 'scripts' => ['pre' => [], 'post' => []], 'interfaces' => []]);
	$told = array_filter(pfb_feeds_refusals($gtype, $feeds, $groups, timeout: PFB_CORE_VALIDATE_TIMEOUT), static fn(array $r): bool => $r['line'] > 0 && ($r['of']['id'] ?? '') === $stored['id']);
	return array_map(static fn(array $r): array => ['line' => $r['line'], 'message' => $r['text'], 'severity' => 'error'], array_values($told));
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
	return $interfaces + ['lo0' => pfb_text('common.localhost')];
}

/**
 * The providers of DNSBL Category by ID, one for each file: what it says of the provider, and its categories, by code, with the name and the
 * description in $language (the one chosen on the DNSBL Category page), else in English. A file that lacks a cell is left out, and Shallalist is discontinued.
 *
 * @return array<string, array{title: string, categories: array<string, array{name: string, info: string}>, name: string, feed: string, size: string, website: string, license: string, login: bool}>
 */
function pfb_category_providers(?string $language = NULL, string $files = __DIR__ . '/*_global_usage'): array {
	$language ??= (string) config_get_path('installedpackages/pfblockerngblacklist/blacklist_lang', 'EN');
	$providers = [];
	foreach (glob($files) ?: [] as $file) {
		$about = array_fill_keys(['XML', 'TITLE', 'DESCR', 'FEED', 'SIZE', 'WEBSITE', 'LICENSE', 'REG'], '');
		$code = '';
		$texts = [];
		foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
			if (preg_match('/^(XML|TITLE|DESCR|FEED|SIZE|WEBSITE|LICENSE|REG|NAME|DESC)(?: ([A-Z]{2}))?:\s*(.*?)\s*$/D', $line, $m) !== 1) {
				continue;
			}
			[, $what, $in, $value] = $m;
			if (isset($about[$what])) {
				$about[$what] = $about[$what] ?: $value;
			} elseif ($in === '') {
				$code = $value;
				$texts[$code] = [];
			} else {
				$texts[$code][$what][$in] = html_entity_decode(strip_tags($value), ENT_QUOTES);
			}
		}
		$id = strtolower(preg_replace('/\W/', '', $about['XML']));
		if (!in_array('', array_diff_key($about, ['REG' => '']), TRUE) && $about['TITLE'] !== 'Shallalist') {
			$say = static fn(array $text, string $what): string => (string) (($text[$what][$language] ?? '') ?: ($text[$what]['EN'] ?? ''));
			$providers[$id] = ['title' => $about['TITLE'], 'categories' => [], 'name' => html_entity_decode($about['DESCR'], ENT_QUOTES), 'feed' => $about['FEED'], 'size' => $about['SIZE'],
				'website' => $about['WEBSITE'], 'license' => $about['LICENSE'], 'login' => $about['REG'] !== ''];
			foreach ($texts as $code => $text) {
				$providers[$id]['categories'][$code] = ['name' => $say($text, 'NAME') ?: (string) $code, 'info' => $say($text, 'DESC')];
			}
		}
	}
	return $providers;
}

/** The countries of the GeoIP database: the name of each by its code. @return array<string, string> */
function pfb_geoip_countries(): array {
	preg_match_all('/(?:^|,)\s*(\w+)\s*\[\s*(.*?)\s*\]/u', pfb_geoip_isos(), $found);
	return array_combine($found[1], $found[2]);
}

/**
 * What an entry of the country database is, and its name with its code. Core's list has the continents and Proxy_and_Satellite too, with
 * `Continent` and `GeoIP` in the place of a name.
 *
 * @return array{0: string, 1: string} the name is '' for what has only its code
 */
function pfb_geoip_shown(string $code, string $name): array {
	return match ($name) {
		'Continent' => [pfb_text('group.kind.continent'), ''],
		'GeoIP'     => ['GeoIP', ''],
		default     => [pfb_text('group.kind.country'), "{$name} ({$code})"],
	};
}

/** What the group editor can add to a group of $gtype, in the order of its buttons. A `list` is a stored Custom List. @return list<string> */
function pfb_group_entry_kinds(string $gtype): array {
	return $gtype === 'dnsbl' ? ['feed', 'category', 'list'] : ['feed', 'country', 'asn', 'list'];
}

/**
 * What the group editor offers for $term, of the $kind that the user chose (pfb_group_entry_kinds()). Of the feeds it has the type's stored ones
 * first and then the catalog's others, but none that the catalog calls discontinued, except the user's own version of one.
 *
 * Each has the entry's `value`, `<kind>|<ref>`, the `name` it gets, and the `kind` that its row shows. A country or an AS number has `ref`, which
 * one it is. `title`, the `notes` (HTML) that stand in brackets after it, and a short `tag` in place of `kind` are for the search alone, and `warning` says why the entry does nothing. A feed has the
 * `action` that it starts with in a DNSBL group (a Custom List takes that of the group's entries), and a stored one `noaaaa`, whether it can have the action No AAAA.
 *
 * @return list<array{value: string, name: string, kind: string, ref?: string, title?: string, notes?: list<string>, tag?: string, warning?: string, action?: string, noaaaa?: bool}>
 */
function pfb_group_entry_search(string $gtype, string $kind, string $term): array {
	$term = trim($term);
	$has = static fn(string ...$texts): bool => $term === '' || array_filter($texts, static fn(string $t): bool => mb_stripos($t, $term) !== FALSE) !== [];
	$found = [];
	switch (in_array($kind, pfb_group_entry_kinds($gtype), TRUE) ? $kind : '') {
		case 'list':
		case 'feed':
			$stored = [];
			$catalog = pfb_catalog_feeds($gtype);
			$offers = array_column(pfb_catalog_offers($gtype), NULL, 'id');
			$discontinued = array_diff_key($catalog, $offers);
			$short = static fn(string $name, string $shown): array => $name === $shown ? [] : [pfb_text_html('group.add.note.short_name', ['name' => $name])];	// what the logs show
			foreach (pfb_shared_feeds_stored("feeds/{$gtype}", 0) as $feed) {
				if (!is_array($feed) || !is_string($feed['id'] ?? NULL) || !is_string($feed['name'] ?? NULL)) {
					continue;
				}
				$stored[$feed['id']] = TRUE;
				$typed = isset($feed['text']);
				$offer = $offers[$feed['id']] ?? $offers[$feed['catalog_feed'] ?? ''] ?? [];
				$url = pfb_feed_shown_url($feed, $catalog);
				$shown = pfb_feed_shown_name($feed, $catalog);
				if ($typed === ($kind === 'list') && !isset($discontinued[$feed['id']]) && $has($feed['name'], $shown, $url)) {
					$found[] = ['value' => "feed|{$feed['id']}", 'name' => $shown, 'kind' => $typed ? pfb_text('feeds.kind.typed') : pfb_text('group.kind.feed')]
						+ ($typed ? [] : ['notes' => [...(isset($catalog[$feed['id']]) ? $short($feed['name'], $shown) : []), ...($url === '' ? [] : [pfb_text_html('group.add.note.address', ['address' => $url])]),
							...(($offer['register'] ?? '') !== '' && pfb_feed_use_errors(pfb_feed_now($feed, $catalog)) !== [] ? [pfb_text_html('feeds.account')] : [])]])
						+ ($typed ? [] : ['action' => ($offer['permit'] ?? FALSE) ? 'Permit' : 'Deny']) + ['noaaaa' => pfb_feed_takes_no_aaaa($feed)];
				}
			}
			foreach ($kind === 'feed' ? array_diff_key($offers, $stored) : [] as $id => $feed) {
				if ($has($feed['header'], $feed['feed'] ?? '', $feed['url'])) {
					$shown = ($feed['feed'] ?? '') ?: $feed['header'];
					$found[] = ['value' => "feed|{$id}", 'name' => $shown, 'kind' => pfb_text('group.kind.catalog'), 'tag' => pfb_text('group.add.predefined')]
						+ ['notes' => [...$short($feed['header'], $shown), ...($feed['register'] === '' ? [] : [pfb_text_html('feeds.account')])], 'action' => $feed['permit'] ? 'Permit' : 'Deny'];
				}
			}
			break;
		case 'category':
			$providers_on = pfb_category_providers_on(PfbConfig::readSection('installedpackages/pfblockerngblacklist'));
			foreach (pfb_category_providers() as $id => $provider) {
				$off = in_array($id, $providers_on, TRUE) ? [] : ['warning' => pfb_text('group.entry.provider_off')];
				foreach ($provider['categories'] as $code => $category) {
					if ($has($category['name'], "{$provider['title']}_{$code}", $category['info'])) {
						$found[] = ['value' => "category|{$id}/{$code}", 'name' => $category['name'], 'kind' => pfb_text('group.kind.category', ['provider' => $provider['title']]),
							'tag' => $provider['title'], 'notes' => $category['info'] === '' ? [] : [htmlspecialchars($category['info'])]] + $off;
					}
				}
			}
			break;
		case 'country':
			foreach (pfb_geoip_countries() as $code => $name) {
				if ($has($code, $name)) {
					[$what, $ref] = pfb_geoip_shown($code, $name);
					$found[] = ['value' => "country|{$code}", 'name' => $code, 'kind' => $what, 'ref' => $ref] + ($ref === '' ? [] : ['title' => $name, 'notes' => [pfb_text_html('group.add.note.code', ['code' => $code])]]);
				}
			}
			break;
		case 'asn':
			foreach (mb_strlen($term) > 2 ? pfb_asn_search($term) : [] as $asn) {
				if (preg_match('/^(AS\d+)\b\s*(.*)$/Du', trim($asn), $m) === 1) {
					$owner = trim($m[2], "[] |\t");
					$found[] = ['value' => "asn|{$m[1]}", 'name' => $m[1], 'kind' => pfb_text('group.kind.asn'), 'ref' => trim("{$m[1]} {$owner}"), 'notes' => $owner === '' ? [] : [pfb_text_html('group.add.note.name', ['name' => $owner])]];
				}
			}
			break;
	}
	return array_slice($found, 0, $kind === 'country' ? NULL : 100);	// all countries: a list of them that ends in the middle looks complete
}

/**
 * The cells of an entry's row in the group editor: `value` is `<kind>|<ref>`, and `new|<content>|<base64>` a Custom List that the save makes
 * (pfb_group_new_ref()).
 */
const PFB_ENTRY_ROW = ['value' => '', 'state' => 'Enabled', 'action' => 'Deny', 'name' => '', 'script_pre' => '', 'script_post' => ''];

/** What the $ref of a new Custom List says: its content (`domains` also for an IP list), its text, and the start of it to show. @return array{content: string, text: string, shown: string}|null */
function pfb_group_new_ref(string $ref): ?array {
	[$content, $base64] = array_pad(explode('|', $ref, 2), 2, '');
	$text = base64_decode($base64, TRUE);
	if ($text === FALSE || !in_array($content, ['domains', ...PFB_FEED_CONTENTS], TRUE)) {
		return NULL;
	}
	$lines = explode("\n", trim($text), 2);
	return ['content' => $content, 'text' => $text, 'shown' => mb_strimwidth(trim($lines[0]), 0, 60, '…') . (isset($lines[1]) ? ' …' : '')];
}

/**
 * The new Custom List that the group editor's panel posts (`name`, `text`, and `contentkind` in a DNSBL group), with the check that a save in the
 * editor of Custom Lists makes. Nothing is stored: the save of the group does that.
 *
 * @param array<mixed> $post
 * @return array{errors: list<string>, item?: array{value: string, name: string, kind: string, ref: string, noaaaa: bool}} plain texts, and the entry to add, as pfb_group_entry_search() has them
 */
function pfb_group_new_list(array $post, string $gtype): array {
	[$feeds, $groups] = [pfb_shared_feeds_stored("feeds/{$gtype}", 0), pfb_shared_feeds_stored("feeds/{$gtype}", 1)];
	[$feed, $errors] = pfb_feed_posted($post, $gtype, ['id' => pfb_feed_id_new(), 'text' => ''], ['catalog' => [], 'names' => array_column(array_filter($feeds, 'is_array'), 'name'), 'on' => FALSE,
		'scripts' => ['pre' => [], 'post' => []], 'interfaces' => []]);
	if (trim((string) base64_decode($feed['text'])) === '') {
		$errors[] = pfb_text('group.add.error.empty');
	}
	$errors = $errors ?: pfb_feeds_faults($gtype, [...$feeds, $feed], $groups);
	if ($errors !== []) {
		return ['errors' => $errors];
	}
	$ref = ($feed['content'] ?? 'domains') . '|' . $feed['text'];
	return ['errors' => [], 'item' => ['value' => "new|{$ref}", 'name' => $feed['name'], 'kind' => pfb_text('group.kind.new'), 'ref' => pfb_group_new_ref($ref)['shown'] ?? '', 'noaaaa' => pfb_feed_takes_no_aaaa($feed)]];
}

/** The rows of a stored group's $items. @return list<array<string, string>> */
function pfb_group_rows_stored(array $items): array {
	$rows = [];
	foreach (array_filter($items, 'is_array') as $item) {
		$cells = array_filter(array_intersect_key($item, PFB_ENTRY_ROW), 'is_string');
		$rows[] = ['value' => ($item['kind'] ?? '') . '|' . pfb_entry_ref($item)] + $cells + PFB_ENTRY_ROW;
	}
	return $rows;
}

/** The rows of the posted group editor, `entry-<n>` beside `state-<n>` and so on, in the posted order. @return array<int, array<string, string>> */
function pfb_group_rows_posted(array $post): array {
	$rows = [];
	foreach (array_keys($post) as $key) {
		if (preg_match('/^entry-(\d+)$/D', (string) $key, $m) === 1) {
			$text = static fn(string $field): string => pfb_sanitize_text(is_string($post["{$field}-{$m[1]}"] ?? NULL) ? $post["{$field}-{$m[1]}"] : '');
			$rows[(int) $m[1]] = ['value' => $text('entry'), 'state' => $text('state') === 'Disabled' ? 'Disabled' : 'Enabled', 'action' => pfb_entry_action(['action' => $text('action')]),
				'name' => $text('name'), 'script_pre' => $text('script_pre'), 'script_post' => $text('script_post')];
		}
	}
	return $rows;
}

/** Every how many hours each of the frequencies to choose from checks a feed. */
const PFB_CRON_HOURS = ['01hour' => 1, '02hours' => 2, '03hours' => 3, '04hours' => 4, '06hours' => 6, '08hours' => 8, '12hours' => 12, 'EveryDay' => 24, 'Weekly' => 168];

/** The frequency at which to check a feed of the catalog whose group there says $cron: a lower one when the feed is updated less often than that, as $stated (pfb_feed_updates_html()). */
function pfb_catalog_feed_frequency(string $stated, string $cron): string {
	preg_match('/^P(T?)(\d+)([MHDW])$/D', $stated, $part);
	$hours = (int) ($part[2] ?? 0) * match (($part[1] ?? '') . ($part[3] ?? '')) { 'TM' => 1 / 60, 'TH' => 1, 'D' => 24, 'W' => 168, 'M' => 720, default => 0 };
	$lower = array_filter(PFB_CRON_HOURS, static fn(int $every): bool => $every <= $hours && $every > (PFB_CRON_HOURS[$cron] ?? INF));
	return array_key_last($lower) ?? $cron;
}

/** @return array<string, string> how often to check each feed of the catalog of $gtype, by ID */
function pfb_catalog_frequencies(string $gtype): array {
	$cron = [];
	foreach (pfb_feeds_catalog()[$gtype] ?? [] as $group) {
		foreach ($group['feeds'] ?? [] as $feed) {
			foreach ([$feed, ...$feed['alternate'] ?? []] as $one) {
				$cron += [$one['id'] => pfb_catalog_feed_frequency($one['update_frequency'] ?? $feed['update_frequency'] ?? '', (string) ($group['cron'] ?? ''))];
			}
		}
	}
	return $cron;
}

/**
 * The $rows of the group editor (pfb_group_rows_posted()) as the entries to store. A feed of the catalog that is not stored yet becomes a stored
 * one, and so does a new Custom Source.
 *
 * @param array<int, array<string, string>> $rows
 * @param list<mixed> $items the group's stored entries, whose other cells stay
 * @param list<mixed> $feeds the type's stored feeds
 * @param array{pre: array<string, string>, post: array<string, string>} $scripts the scripts to choose from
 * @return array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>, 2: list<string>} the entries; the feeds, with the new ones; plain texts
 */
function pfb_group_entries(array $rows, string $gtype, array $items, array $feeds, array $scripts): array {
	global $pfb;

	$catalog = pfb_catalog_feeds($gtype);
	$by_id = array_column(array_filter($feeds, 'is_array'), NULL, 'id');
	$was = [];
	foreach (array_filter($items, 'is_array') as $item) {
		$was[($item['kind'] ?? '') . '|' . pfb_entry_ref($item)] ??= $item;
	}
	$made = $names = $errors = [];
	foreach ($rows as $row) {
		$value = $row['value'];
		[$kind, $ref] = array_pad(explode('|', $value, 2), 2, '');
		if ($kind === 'new' && ($new = pfb_group_new_ref($ref)) !== NULL) {
			$errors = [...$errors, ...pfb_feed_name_errors($row['name'])];
			if ($row['name'] !== '' && in_array($row['name'], array_column($by_id, 'name'), TRUE)) {
				$errors[] = pfb_text('feed.error.name_taken', ['name' => $row['name']]);
				continue;
			}
			$ref = pfb_feed_id_new();
			$by_id[$ref] = $feeds[] = ['id' => $ref, 'name' => $row['name'], 'text' => base64_encode(pfb_sanitize_text_area($new['text'])),
				'state' => 'Enabled'] + ($gtype === 'dnsbl' ? [] : ['cron' => 'Weekly']) + ($gtype === 'dnsbl' && $new['content'] !== 'domains' ? ['content' => $new['content']] : []);
			$kind = 'feed';
			$value = "feed|{$ref}";
		}
		$kinds = $gtype === 'dnsbl' ? ['feed', 'category'] : ['feed', 'country', 'asn'];
		if (!in_array($kind, $kinds, TRUE) || preg_match(PFB_ENTRY_REFS[$kind], $ref) !== 1) {
			$errors[] = pfb_text('group.error.entry', ['entry' => $value]);
			continue;
		}
		if (isset($made[$value])) {
			continue;	// the same thing twice says nothing more
		}
		$on = $row['state'] !== 'Disabled';
		$item = ['state' => $on ? 'Enabled' : 'Disabled'] + ($gtype === 'dnsbl' ? ['action' => $row['action']] : []);
		$name = '';
		if ($kind === 'feed') {
			if (!isset($by_id[$ref]) && isset($catalog[$ref])) {
				$by_id[$ref] = $feeds[] = pfb_feed_of_catalog($catalog[$ref], pfb_catalog_frequencies($gtype)[$ref] ?? '', array_column($by_id, 'name'));
			}
			$feed = $by_id[$ref] ?? NULL;
			if ($feed === NULL) {
				$errors[] = pfb_text('group.error.feed_gone');
				continue;
			}
			$name = (string) ($feed['name'] ?? '');
			foreach ($on ? pfb_feed_use_errors(pfb_feed_now($feed, $catalog)) : [] as $error) {
				$errors[] = pfb_feed_shown_name($feed, $catalog) . ": {$error}";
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
			$name = $row['name'] === '' ? $ref : $row['name'];
			$errors = [...$errors, ...pfb_feed_name_errors($name)];
			$item += [$kind === 'country' ? 'code' : 'asn' => $ref, 'name' => $name];
			foreach (['pre', 'post'] as $when) {
				$script = $row["script_{$when}"];
				if ($script !== '' && !isset($scripts[$when][$script])) {
					$errors[] = pfb_text('feed.error.script', ['name' => $script]);
				}
				$item["script_{$when}"] = $script;
			}
			$notice = $on && $kind === 'country' ? pfb_country_credential_notice() : '';
			if ($notice !== '') {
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

/**
 * The firewall rules that a new IP group for a category starts with: attackers come in, and infected devices call out. A category that is not
 * here starts without rules, such as one that allows addresses.
 */
const PFB_CATEGORY_ACTIONS = ['cat.ip.attackers' => 'Deny_Inbound', 'cat.ip.malware' => 'Deny_Outbound', 'cat.ip.spam' => 'Deny_Inbound', 'cat.ip.scanners' => 'Deny_Inbound', 'cat.ip.anonymizers' => 'Deny_Inbound',
	'cat.ip.bypass' => 'Deny_Outbound', 'cat.ip.file-sharing' => 'Deny_Outbound', 'cat.ip.block-by-default' => 'Deny_Inbound'];

/** The name of a new group for the category with this ID, such as `File_sharing` for `cat.ip.file-sharing`: the same in every language. */
function pfb_category_group_name(string $category): string {
	return ucfirst((string) preg_replace(['/^.*\./', '/\W/'], ['', '_'], $category));
}

/** The names of the stored $groups, by their place. @param list<mixed> $groups @return list<string> */
function pfb_group_names(array $groups): array {
	return array_map(static fn(mixed $g): string => is_array($g) && is_string($g['aliasname'] ?? NULL) ? $g['aliasname'] : '', $groups);
}

/**
 * What the group editor opens with for a link of another page: `add` a feed of the catalog by ID, or `addgroup` with
 * `Whitelist|<address>|<note>`.
 *
 * @param list<mixed> $groups the stored groups
 * @param string $category the ID of the category in which the user found the feed; its first one, when it is not in that
 * @param ?string $into the name of the group to add the feed to, '' for a new one, or NULL for the first one that is named for the category and whose action is not the opposite of what the feed is for
 * @return ?array{0: int, 1: array<string, mixed>, 2: list<array<string, string>>} the group's place, the group, and the rows to add; NULL when
 *   the catalog does not offer the feed any more
 */
function pfb_group_prefill(string $gtype, string $action, string $what, array $groups, string $category = '', ?string $into = NULL): ?array {
	$names = pfb_group_names($groups);
	if ($action === 'addgroup' && str_starts_with($what, 'Whitelist|')) {
		[, $address, $note] = array_pad(explode('|', (string) preg_replace('/\p{C}+/u', ' ', mb_convert_encoding($what, 'UTF-8', 'UTF-8')), 3), 3, '');	// one line, and nothing that the user does not see, whatever the link says
		return [count($groups), ['aliasname' => pfb_feed_free_name('Whitelist', $names), 'description' => 'pfBlockerNG Whitelist', 'action' => 'Permit_Outbound'],
			[['value' => 'new|domains|' . base64_encode($note === '' ? $address : "{$address} # {$note}"), 'name' => pfb_feed_free_name('Whitelist_custom', array_column(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'name'))] + PFB_ENTRY_ROW]];
	}
	$feed = array_column(pfb_catalog_offers($gtype), NULL, 'id')[$what] ?? NULL;
	if ($action !== 'add' || $feed === NULL) {
		return NULL;
	}
	$in = $feed['categories'] ?? [];
	$category = in_array($category, $in, TRUE) ? $category : $in[0] ?? '';
	$name = pfb_category_group_name($category);
	$opposite = $feed['permit'] ? '/Deny|Native/' : '/Permit|Exempt|Native/';	// such a group would block what the feed says to allow, or allow what it says to block; the rules for an Alias Native are the user's own
	$at = current(array_filter(array_keys($names), static fn(int $n): bool => $into !== NULL ? $into !== '' && $names[$n] === $into
		: preg_match("/^{$name}(_\d+)?$/D", $names[$n]) === 1 && preg_match($opposite, (string) ($groups[$n]['action'] ?? '')) !== 1));
	$group = $at !== FALSE ? $groups[$at] : ['aliasname' => pfb_feed_free_name($name, $names), 'description' => pfb_catalog_categories($gtype)[$category]['description'] ?? '',
		'action' => $gtype === 'dnsbl' ? 'unbound' : ($feed['permit'] ? 'Disabled' : PFB_CATEGORY_ACTIONS[$category] ?? 'Disabled'), 'block_response' => 'default', 'block_log' => 'default'];
	$rows = [];
	if (!in_array($what, array_map('pfb_entry_ref', is_array($group['item'] ?? NULL) ? $group['item'] : []), TRUE)) {	// off, when it first needs a key or a credential set
		$stored = array_column(array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'is_array'), NULL, 'id');
		$usable = pfb_feed_use_errors(pfb_feed_now($stored[$what] ?? pfb_feed_of_catalog($feed, '', []), pfb_catalog_feeds($gtype))) === [];
		$rows = [['value' => "feed|{$what}", 'state' => $usable ? 'Enabled' : 'Disabled', 'action' => $feed['permit'] ? 'Permit' : 'Deny'] + PFB_ENTRY_ROW];
	}
	return [$at === FALSE ? count($groups) : $at, $group, $rows];
}

/** The choice of the group to add the catalog's feed $id to: a new one for $category, or one of the stored $groups. The one at $rowid is open. */
function pfb_group_add_to(string $gtype, string $id, string $category, array $groups, int $rowid): Form_StaticText {
	$names = pfb_group_names($groups);
	$feed = array_column(pfb_catalog_offers($gtype), NULL, 'id')[$id];
	$new = pfb_group_prefill($gtype, 'add', $id, $groups, $category, '')[1]['aliasname'];
	$choices = ['' => pfb_text('group.add_to.new', ['name' => $new])];
	foreach (array_filter($names, static fn(string $name): bool => $name !== '') as $name) {
		$choices[$name] = $name;
	}
	$open = isset($groups[$rowid]) ? $names[$rowid] : '';
	$html = '';
	foreach ($choices as $into => $text) {	// links, so what the menu shows is always the group that is open
		$url = '/pfblockerng/pfblockerng_category_edit.php?' . http_build_query(['type' => $gtype, 'act' => 'add', 'atype' => $id, 'category' => $category, 'into' => $into]);
		[$class, $current] = (string) $into === $open ? [' class="active"', ' aria-current="true"'] : ['', ''];
		$html .= "<li{$class}><a href=\"" . htmlspecialchars($url) . "\"{$current}>" . htmlspecialchars($text) . '</a></li>';
	}
	$label = pfb_text('group.add_to.label', ['name' => $feed['header']]);
	return new Form_StaticText($label, '<div id="pfb_add_to" class="btn-group"><span id="pfb_add_to_label" class="sr-only">' . htmlspecialchars($label)
		. '</span><button type="button" id="pfb_add_to_open" aria-labelledby="pfb_add_to_label pfb_add_to_open" class="btn btn-default dropdown-toggle" data-toggle="dropdown" aria-haspopup="true" aria-expanded="false">'
		. htmlspecialchars($choices[$open]) . " <span class=\"caret\"></span></button><ul class=\"dropdown-menu\">{$html}</ul></div>");
}

/** The address that the pages show for the stored feed $feed, '' for a Custom List: the catalog's where the two differ only in the user's key, which the stored one can hold in place of _API_KEY_. */
function pfb_feed_shown_url(array $feed, array $catalog): string {
	return $catalog[$feed['id']]['url'] ?? pfb_catalog_feed_url((string) ($feed['url'] ?? ''), $catalog[$feed['catalog_feed'] ?? '']['url'] ?? '');
}

/** The name that the pages show for the stored feed $feed: the catalog's for a feed of it, with the user's own after it for an own version of one. */
function pfb_feed_shown_name(array $feed, array $catalog): string {
	[$name, $of] = [(string) ($feed['name'] ?? ''), $catalog[$feed['catalog_feed'] ?? '']['feed'] ?? ''];
	return ($catalog[$feed['id']]['feed'] ?? '') ?: (in_array($of, ['', $name], TRUE) ? $name : "{$of} ({$name})");
}

/** The name that the group editor shows for the entry $row. @param array<string, mixed> $with the feeds, catalog and providers of pfb_group_row_html() */
function pfb_group_entry_name(array $row, array $with): string {
	[$kind, $ref] = array_pad(explode('|', $row['value'], 2), 2, '');
	return match ($kind) {
		'feed'     => isset($with['feeds'][$ref]) ? pfb_feed_shown_name($with['feeds'][$ref], $with['catalog']) : (($with['catalog'][$ref]['feed'] ?? '') ?: $with['catalog'][$ref]['header'] ?? $ref),
		'category' => (string) ($with['providers'][strtok($ref, '/')]['categories'][explode('/', $ref, 2)[1] ?? '']['name'] ?? $ref),
		'new'      => $row['name'],
		default    => $row['name'] === '' ? $ref : $row['name'],
	};
}

/**
 * The group editor's table row number $n of the entry $row, or with $row['value'] '' the template that its script fills in for a new one.
 *
 * @param array{feeds: array<string, array<string, mixed>>, catalog: array<string, array<string, mixed>>, scripts: array{pre: array<string, string>, post: array<string, string>}, providers: array<string, array<string, mixed>>, countries?: array<string, string>} $with
 *   the type's stored feeds by ID, pfb_catalog_feeds(), the scripts to choose from, pfb_category_providers(), and pfb_geoip_countries()
 */
function pfb_group_row_html(string $gtype, string $n, array $row, array $with, bool $named = FALSE): string {
	[$kind, $ref] = array_pad(explode('|', $row['value'], 2), 2, '');
	$named = $named || in_array($kind, ['country', 'asn', 'new'], TRUE);
	$select = static function (string $field, string $label, string $chosen, array $options) use ($n): string {
		$html = "<select class=\"form-control\" name=\"{$field}-{$n}\" id=\"{$field}-{$n}\" aria-label=\"{$label}\">";
		foreach ($options as $value => $text) {
			$html .= '<option value="' . htmlspecialchars((string) $value) . '"' . ((string) $value === $chosen ? ' selected' : '') . '>' . htmlspecialchars($text) . '</option>';
		}
		return "{$html}</select>";
	};
	$feed = $with['feeds'][$ref] ?? NULL;
	$name = pfb_group_entry_name($row, $with);
	[$country, $which] = $kind === 'country' && isset($with['countries'][$ref]) ? pfb_geoip_shown($ref, $with['countries'][$ref]) : [pfb_text('group.kind.country'), ''];
	if ($which === '' && in_array($kind, ['country', 'asn'], TRUE) && $ref !== $name) {
		$which = $ref;
	}
	$new = $kind === 'new' ? pfb_group_new_ref($ref) : NULL;
	$which = $new['shown'] ?? $which;
	$what = match (TRUE) {
		$row['value'] === ''                    => '',
		$kind === 'new'                         => pfb_text_html('group.kind.new'),
		$kind === 'country'                     => htmlspecialchars($country),
		$kind === 'asn'                         => pfb_text_html('group.kind.asn'),
		$kind === 'category'                    => pfb_text_html('group.kind.category', ['provider' => (string) ($with['providers'][strtok($ref, '/')]['title'] ?? strtok($ref, '/'))])
			. (in_array(strtok($ref, '/'), pfb_category_providers_on(PfbConfig::readSection('installedpackages/pfblockerngblacklist')), TRUE) ? ''
				: ' <span class="text-danger">' . pfb_text_html('group.entry.provider_off') . '</span>'),
		isset($feed['text'])                    => pfb_text_html('feeds.kind.typed'),
		$feed !== NULL                          => pfb_text_html('group.kind.feed'),
		isset($with['catalog'][$ref])           => pfb_text_html('group.kind.catalog'),
		default                                 => '<span class="text-danger">' . pfb_text_html('group.kind.gone') . '</span>',
	};
	$shown = $named ? "<input type=\"text\" class=\"form-control\" name=\"name-{$n}\" id=\"name-{$n}\" value=\"" . htmlspecialchars($name) . '" aria-label="' . pfb_text_html('feed.name.label') . '" /><small class="pfb-entry-ref text-muted">' . htmlspecialchars($which) . '</small>'
		: '<span class="pfb-entry-name">' . ($feed !== NULL && $kind === 'feed' ? '<a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars(pfb_feed_url($gtype, $ref)) . '">' . htmlspecialchars($name) . '</a>' : htmlspecialchars($name)) . '</span>';
	$scripts = '';
	if ($gtype !== 'dnsbl') {
		foreach (['pre' => pfb_text_html('feed.script.pre'), 'post' => pfb_text_html('feed.script.post')] as $when => $label) {
			$has = $row["script_{$when}"];
			$options = ['' => pfb_text('feed.script.none')] + $with['scripts'][$when] + ($has === '' ? [] : [$has => $has]);
			$scripts .= $with['scripts'] === ['pre' => [], 'post' => []] && $has === '' ? '' : '<td class="pfb-entry-script" data-label="' . $label . '">' . ($named && $kind !== 'new' ? $select("script_{$when}", $label, $has, $options) : '') . '</td>';
		}
	}
	return "<tr class=\"pfb-entry\"><td>{$shown}<input type=\"hidden\" name=\"entry-{$n}\" value=\"" . htmlspecialchars($row['value']) . "\" /></td><td class=\"pfb-entry-kind\">{$what}</td><td>"
		. $select('state', pfb_text_html('group.state.label'), $row['state'], ['Enabled' => pfb_text('common.on'), 'Disabled' => pfb_text('common.off')]) . '</td>'
		. ($gtype === 'dnsbl' ? '<td>' . $select('action', pfb_text_html('group.action.label'), $row['action'], ['Deny' => pfb_text('group.action.deny'), 'Permit' => pfb_text('group.action.permit')]
			+ ($row['value'] === '' || $row['action'] === 'NoAAAA' || $new !== NULL && $new['content'] !== 'regex' || $feed !== NULL && pfb_feed_takes_no_aaaa($feed) ? ['NoAAAA' => pfb_text('group.action.no_aaaa')] : [])) . '</td>' : $scripts)
		. '<td>' . pfb_row_icon('fa-trash-can no-confirm pfb-entry-remove', pfb_text_html('group.remove'), 'type="button"') . '</td></tr>';
}

/**
 * The panel below the group editor's table that adds an entry (issue #6714), which the page's Add Source button opens. It has a button for each kind of entry, and for each a search field or, for a new Custom List, a small form. Its fields have no names: the group's form does not post them.
 */
function pfb_group_add_panel(string $gtype): string {
	$button = static fn(string $kind, string $label): string => "<button type=\"button\" class=\"btn btn-sm btn-default\" data-add=\"{$kind}\" aria-pressed=\"false\">{$label}</button>";
	$field = static fn(string $id, string $label, string $control): string => "<div class=\"pfb-add-field\"><label for=\"{$id}\">{$label}</label>{$control}</div>";
	$buttons = $fields = '';
	foreach (pfb_group_entry_kinds($gtype) as $kind) {
		[$name, $label, $help] = match ($kind) {
			'feed'     => [pfb_text_html('group.kind.feed'), pfb_text_html('group.add.feed.label'), pfb_text_html('group.add.feed.help')],
			'country'  => [pfb_text_html('group.add.country'), pfb_text_html('group.add.country.label'), pfb_text_html('group.add.country.help')],
			'asn'      => [pfb_text_html('group.kind.asn'), pfb_text_html('group.add.asn.label'), pfb_text_html('group.add.asn.help')],
			'category' => [pfb_text_html('tab.dnsbl_category'), pfb_text_html('group.add.category.label'), pfb_text_html('group.add.category.help')],
			'list'     => [pfb_text_html('group.add.list'), pfb_text_html('group.add.list.label'), pfb_text_html('group.add.list.help')],
		};
		$buttons .= $button($kind, $name);
		$fields .= "<div data-kind=\"{$kind}\" hidden>" . $field("pfb_add_{$kind}", $label, "<input type=\"search\" class=\"form-control\" id=\"pfb_add_{$kind}\" autocomplete=\"off\" placeholder=\"" . pfb_text_html('group.add.placeholder') . '" />')
			. "<span class=\"help-block\">{$help}</span></div>";
	}
	$contents = '';
	foreach ($gtype === 'dnsbl' ? pfb_feed_contents() : [] as $content => $label) {
		$contents .= "<option value=\"{$content}\">" . htmlspecialchars($label) . '</option>';
	}
	$text_help = pfb_feed_text_help($gtype, pfb_text_html('group.add.new.help.asn'));
	return '<div id="pfb_add_panel" class="well well-sm" role="group" aria-labelledby="pfb_add_title" hidden>'
		. '<div class="pfb-add-head"><strong id="pfb_add_title">' . pfb_text_html('group.add.button') . '</strong><button type="button" class="btn btn-xs btn-default" id="pfb_add_close">' . pfb_text_html('common.close') . '</button></div>'
		. "<div class=\"pfb-add-kinds\">{$buttons}" . $button('new', pfb_text_html('group.add.new')) . "</div>{$fields}"
		. '<div data-kind="new" hidden><div class="pfb-add-row">' . $field('pfb_new_name', pfb_text_html('feed.name.label'), '<input type="text" class="form-control" id="pfb_new_name" autocomplete="off" />')
		. ($contents === '' ? '' : $field('pfb_new_content', pfb_text_html('feed.content.label'), "<select class=\"form-control\" id=\"pfb_new_content\">{$contents}</select>")) . '</div>'
		. $field('pfb_new_text', pfb_text_html('group.add.entries.label'), '<textarea class="form-control" id="pfb_new_text" rows="5" wrap="off" spellcheck="false"></textarea>')
		. '<span class="help-block">' . $text_help . ($gtype === 'dnsbl' ? '' : '<br />') . pfb_text_html('group.add.new.help') . '</span>'
		. '<div id="pfb_new_errors" class="alert alert-danger" role="alert" hidden></div>'
		. '<div class="pfb-add-foot"><button type="button" class="btn btn-sm btn-success" id="pfb_new_add"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i>' . pfb_text_html('group.add.submit') . '</button>'
		. '<a target="_blank" rel="noopener noreferrer" id="pfb_new_editor" href="' . htmlspecialchars(pfb_feed_url($gtype, '', PFB_FEED_TYPED)) . '">' . pfb_text_html('group.add.editor') . ' <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i></a></div></div>'
		. '<small class="text-muted">' . pfb_text_html('group.add.save', ['button' => pfb_text('group.save', ['type' => pfb_list_type_name($gtype)])]) . '</small></div>';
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

/** The icon that stands for the address of a feed: a link when the browser can open it. */
function pfb_feed_address_html(string $url): string {
	if ($url === '') {
		return '';
	}
	$html = htmlspecialchars($url, ENT_QUOTES | ENT_SUBSTITUTE);
	$text = "<span class=\"sr-only\">{$html}</span>";
	if (preg_match('~^https?://~i', $url) === 1) {
		$open = pfb_text_html('feeds.address.open', ['address' => $url]);
		return "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"{$html}\" class=\"pfb-action fa-solid fa-globe\" aria-label=\"{$open}\" title=\"{$open}\">{$text}</a>";
	}
	$icon = preg_match('~^(/|file://)~i', $url) === 1 ? 'fa-file-lines' : 'fa-server';
	return "<i role=\"img\" class=\"pfb-action fa-solid {$icon}\" aria-label=\"{$html}\" title=\"{$html}\">{$text}</i>";
}

/** The link of a feed that needs an account: to $register, the page of the catalog where the user gets one, else to the user's own credential set $set. */
function pfb_feed_account_html(string $register, string $set): string {
	if ($register === '' && $set === '') {
		return '';
	}
	[$to, $words] = $register !== '' ? ['target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($register), pfb_text_html('feeds.account.get', ['address' => $register])]
		: ['href="' . htmlspecialchars(pfb_credential_set_url($set)), pfb_text_html('feeds.account.set', ['name' => $set])];
	return "<a {$to}\" class=\"pfb-action fa-solid fa-user\" aria-label=\"{$words}\" title=\"{$words}\"></a>";
}

/**
 * The button after the name $title of a feed, and the box that it opens: the $name that the logs show, and what the catalog says of $feed (issue #6734).
 * The browser itself opens and closes a popover, also for a keyboard, and keeps it above the table.
 *
 * @param array<string, mixed>                $feed  of the catalog; what it leaves out is not shown
 * @param array<string, array<string, mixed>> $feeds those of the catalog, by ID, for the names of the ones that include it
 */
function pfb_feed_info_html(string $id, string $title, string $name, array $feed, array $feeds): string {
	$included = array_map(static fn(array $in): string => ($in['feed'] ?? '') ?: $in['header'], array_intersect_key($feeds, array_flip($feed['included_in'] ?? [])));
	$items = array_filter([pfb_text_html('feeds.info.short_name', ['name' => $name]),
		($feed['info'] ?? '') === '' ? '' : pfb_text_html('feeds.info.description', ['text' => $feed['info']]),
		($feed['script'] ?? '') === '' ? '' : pfb_text_html('feeds.catalog.script', ['name' => $feed['script']]),
		$included === [] ? '' : pfb_text_html('feeds.included_in', ['names' => implode(', ', $included)])]);
	$id = htmlspecialchars("pfb_info_{$id}");
	$label = pfb_text_html('feeds.info.label', ['name' => $title]);
	return "<span class=\"text-nowrap\">&nbsp;<button type=\"button\" class=\"pfb-action pfb-info-button fa-solid fa-circle-info\" popovertarget=\"{$id}\" aria-label=\"{$label}\" title=\"{$label}\"></button></span>"
		. "<div popover id=\"{$id}\" class=\"alert alert-info pfb-info\"><ul><li>" . implode('</li><li>', $items) . '</li></ul></div>';
}

/** The Feeds page's rows of the stored feeds of $gtype: what each is, where it is used, and its two actions. */
function pfb_feeds_rows_html(string $gtype): string {
	$catalog = pfb_catalog_feeds($gtype);
	$discontinued = array_diff_key($catalog, array_column(pfb_catalog_offers($gtype), NULL, 'id'));
	$sets = pfb_catalog_credentials();
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	$feeds = array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), static fn(mixed $f): bool => is_array($f) && is_string($f['id'] ?? NULL));
	usort($feeds, static fn(array $a, array $b): int => strnatcasecmp(pfb_feed_shown_name($a, $catalog), pfb_feed_shown_name($b, $catalog)));
	$html = '';
	foreach ($feeds as $feed) {
		$feed = pfb_feed_now($feed, $catalog);
		$kind = pfb_feed_kind($feed, $catalog);
		[$name, $shown] = [(string) ($feed['name'] ?? ''), pfb_feed_shown_name($feed, $catalog)];
		$uses = pfb_feed_uses($feed['id'], $groups);
		$kinds = [PFB_FEED_TYPED => pfb_text_html('feeds.kind.typed'), PFB_FEED_CATALOG => pfb_text_html('feeds.kind.catalog'),
			PFB_FEED_VARIANT => pfb_text_html('feeds.kind.variant'), PFB_FEED_OWN => pfb_text_html('feeds.kind.own')];
		$frequency = $kind === PFB_FEED_TYPED && $gtype === 'dnsbl' ? '' : pfb_feed_frequencies(FALSE)[$feed['cron'] ?? ''] ?? pfb_text('feed.frequency.never');
		$state = ($feed['state'] ?? '') === 'Hold' ? ' (' . pfb_text_html('feed.state.hold') . ')' : '';
		$marks = implode('', array_map(static fn(string $cell): string => '<div><i class="fa-solid fa-triangle-exclamation text-warning" aria-hidden="true"></i> ' . match ($cell) {
			'skip_cert' => pfb_text_html('feed.skip_cert.mark'),
			'old_tls'   => pfb_text_html('feed.old_tls.mark'),
		} . '</div>', pfb_feed_tls_cells($feed)));
		$gone = $discontinued[$kind === PFB_FEED_VARIANT ? $feed['catalog_feed'] : $feed['id']] ?? NULL;
		if ($gone !== NULL && $kind === PFB_FEED_VARIANT && !pfb_feed_at_address((string) ($feed['url'] ?? ''), $gone)) {
			$gone = NULL;	// the user gave it another address
		}
		$entry = $catalog[$feed['id']] ?? $catalog[$feed['catalog_feed'] ?? ''] ?? NULL;
		if ($entry !== NULL && $kind === PFB_FEED_VARIANT) {	// it has a script of its own, and at another address it is another list
			$entry = pfb_feed_at_address((string) ($feed['url'] ?? ''), $entry) ? array_intersect_key($entry, ['info' => TRUE]) : [];
		}
		$edit = pfb_text_html('feeds.edit.label', ['name' => $shown]);
		$remove = pfb_text_html('feeds.delete.label', ['name' => $shown]);
		$delete = $uses !== [] ? '' : '<button type="submit" name="delete" value="' . htmlspecialchars($feed['id']) . "\" class=\"pfb-action fa-solid fa-trash-can\" aria-label=\"{$remove}\" title=\"{$remove}\"><span class=\"sr-only\">"
			. pfb_text_html('common.delete') . '</span></button>';
		$source = $kind === PFB_FEED_CATALOG ? $catalog[$feed['id']] : $feed;
		$set = (string) ($feed['credential'] ?? '');
		$html .= "<tr><td><a href=\"" . htmlspecialchars(pfb_feed_url($gtype, $feed['id'])) . '">' . htmlspecialchars($shown) . '</a>' . ($entry === NULL ? '' : pfb_feed_info_html($feed['id'], $shown, $name, $entry, $catalog))
			. ($gone === NULL ? '' : ' <span class="label label-warning">' . pfb_text_html('feeds.discontinued') . '</span>') . "{$marks}</td><td>{$kinds[$kind]}</td><td class=\"text-nowrap\">"
			. ($kind === PFB_FEED_TYPED ? '' : pfb_feed_address_html(pfb_feed_shown_url($feed, $catalog)) . pfb_feed_account_html($sets[$set]['register'] ?? $source['register'] ?? '', $set)) . '</td><td>' . htmlspecialchars($frequency) . "{$state}</td><td>"
			. (implode(', ', pfb_feed_use_links($gtype, $uses)) ?: pfb_text_html('feeds.unused')) . '</td><td class="text-nowrap"><a class="pfb-action fa-solid fa-pencil" href="'
			. htmlspecialchars(pfb_feed_url($gtype, $feed['id'])) . "\" aria-label=\"{$edit}\" title=\"{$edit}\"><span class=\"sr-only\">"
			. pfb_text_html('common.edit') . "</span></a> {$delete}</td></tr>\n";
	}
	return $html === '' ? '<tr><td colspan="6">' . pfb_text_html('feeds.none') . '</td></tr>' : $html;
}

/** The link that opens the group editor with a feed of the catalog added, which the user found in $category. */
function pfb_feeds_add_html(string $gtype, string $id, string $category, string $label): string {
	return '<a class="pfb-action fa-solid fa-plus" href="' . htmlspecialchars('/pfblockerng/pfblockerng_category_edit.php?' . http_build_query(['type' => $gtype, 'act' => 'add', 'atype' => $id, 'category' => $category]))
		. "\" aria-label=\"{$label}\" title=\"{$label}\"></a>";
}

/** What an alternate of the catalog has from its feed, unless it has its own. */
const PFB_FEED_FACTS = ['feed', 'website', 'info', 'categories', 'method', 'first_published', 'first_published_url', 'update_frequency', 'license', 'license_url', 'commercial_use', 'languages'];

/** The catalog's categories of the feeds of $gtype, by ID. @return array<string, array<string, mixed>> */
function pfb_catalog_categories(string $gtype): array {
	pfb_feeds_catalog($state);
	return array_column($state['categories'][$gtype === 'dnsbl' ? 'dnsbl' : 'ip'] ?? [], NULL, 'id');
}

/**
 * The feeds and alternates that the catalog offers for $gtype, in its order (issue #6106): each with the facts of its feed, with `alternative`,
 * whether it is an alternate, with `permit`, whether it lists what to allow, and with `register`, the page where the user gets the account that it needs, or ''.
 *
 * @return list<array<string, mixed>>
 */
function pfb_catalog_offers(string $gtype): array {
	$catalog = pfb_feeds_catalog();
	$offers = [];
	foreach ($catalog[$gtype] ?? [] as $group) {
		foreach ($group['feeds'] ?? [] as $feed) {
			foreach (($feed['status'] ?? '') === 'discontinued' ? [] : [$feed, ...array_values($feed['alternate'] ?? [])] as $n => $one) {
				if (($one['status'] ?? '') !== 'discontinued') {
					$offers[] = ['alternative' => $n > 0, 'permit' => ($group['action'] ?? '') === 'permit', 'register' => $catalog['credentials'][$one['credential'] ?? '']['register'] ?? $one['register'] ?? '']
						+ $one + array_intersect_key($feed, array_flip(PFB_FEED_FACTS));
				}
			}
		}
	}
	return $offers;
}

/** How a feed is made, in words. */
function pfb_feed_method_html(string $method): string {
	return match ($method) {
		'honeypot'  => pfb_text_html('feeds.method.honeypot'),
		'curated'   => pfb_text_html('feeds.method.curated'),
		'automatic' => pfb_text_html('feeds.method.automatic'),
		'compiled'  => pfb_text_html('feeds.method.compiled'),
		default     => pfb_feed_unknown_html(),
	};
}

/** An icon in place of the words $words, which stay for a mouse and for a screen reader. */
function pfb_feed_icon_html(string $icon, string $words): string {
	return "<i class=\"fa-solid {$icon}\" role=\"img\" aria-label=\"{$words}\" title=\"{$words}\"></i>";
}

/** The icon of a fact that the catalog does not have. */
function pfb_feed_unknown_html(): string {
	return pfb_feed_icon_html('fa-question', pfb_text_html('feeds.unknown'));
}

/** How often a feed is updated, in words: $frequency is `irregular`, or a duration of ISO 8601 with one number and one unit. */
function pfb_feed_updates_html(string $frequency): string {
	if ($frequency === 'irregular') {
		return pfb_text_html('feeds.updated.irregular');
	}
	preg_match('/^(PT?)(\d+)([MHDW])$/D', $frequency, $part);
	$count = $part[2] ?? '';
	$one = $count === '1';
	return match (($part[1] ?? '') . ($part[3] ?? '')) {
		'PTM'   => pfb_text_html('feeds.updated.minutes', ['count' => $count]),
		'PTH'   => $one ? pfb_text_html('feeds.updated.hour') : pfb_text_html('feeds.updated.hours', ['count' => $count]),
		'PD'    => $one ? pfb_text_html('feeds.updated.day') : pfb_text_html('feeds.updated.days', ['count' => $count]),
		'PW'    => $one ? pfb_text_html('feeds.updated.week') : pfb_text_html('feeds.updated.weeks', ['count' => $count]),
		'PM'    => $one ? pfb_text_html('feeds.updated.month') : pfb_text_html('feeds.updated.months', ['count' => $count]),
		default => pfb_feed_unknown_html(),
	};
}

/** Whether the terms of a feed allow commercial use, as an icon with its words. @param array<string, mixed> $feed */
function pfb_feed_commercial_html(array $feed): string {
	[$icon, $words] = match ($feed['commercial_use'] ?? '') {
		'yes'   => ['fa-check text-success', pfb_text_html('feeds.commercial.yes')],
		'no'    => ['fa-times text-danger', pfb_text_html('feeds.commercial.no')],
		default => ['fa-question', pfb_text_html('feeds.commercial.unknown')],
	};
	return pfb_feed_icon_html($icon, $words);
}

/** The license of a feed, as a link to it where the catalog has one. @param array<string, mixed> $feed */
function pfb_feed_license_html(array $feed): string {
	$name = match ($feed['license'] ?? 'unknown') {
		'unknown' => pfb_feed_unknown_html(),
		'custom'  => pfb_text_html('feeds.license.custom'),
		default   => htmlspecialchars($feed['license']),
	};
	return isset($feed['license_url']) ? pfb_feed_link_html($feed['license_url'], $name) : $name;
}

/** A link of the catalog, in a tab of its own, to $url with the markup $html. */
function pfb_feed_link_html(string $url, string $html): string {
	return '<a target="_blank" rel="noopener noreferrer" href="' . htmlspecialchars($url) . "\">{$html}</a>";
}

/**
 * The Feeds page's row of a feed of the catalog. Its data attributes are what pfblockerng_feeds_catalog.js searches, sorts and filters by.
 *
 * @param array<string, mixed>                $feed   of pfb_catalog_offers()
 * @param array<string, array<string, mixed>> $offers the feeds that the catalog offers, by ID
 * @param list<mixed>                         $groups the stored groups
 */
function pfb_feed_offer_html(string $gtype, array $feed, array $offers, array $groups, string $category): string {
	$title = ($feed['feed'] ?? '') ?: $feed['header'];
	$name = htmlspecialchars($title);
	$label = static fn(string $class, string $text): string => " <span class=\"label label-{$class}\">{$text}</span>";
	$language = (string) config_get_path('system/language', '') ?: 'en';
	$languages = array_map(static fn(string $code): string => (string) Locale::getDisplayLanguage($code, $language), $feed['languages'] ?? []);
	$first = htmlspecialchars($feed['first_published'] ?? '');
	$data = ['id' => $feed['id'], 'name' => $title, 'short' => $feed['header'], 'first' => $feed['first_published'] ?? '', 'license' => $feed['license'] ?? 'unknown', 'commercial' => $feed['commercial_use'] ?? 'unknown',
		'account' => $feed['register'] === '' ? 'no' : 'yes', 'languages' => implode(' ', $feed['languages'] ?? [])];
	$attributes = implode(array_map(static fn(string $key, string $value): string => " data-{$key}=\"" . htmlspecialchars($value) . '"', array_keys($data), $data));
	return "<tr{$attributes}><td>" . (isset($feed['website']) ? pfb_feed_link_html($feed['website'], $name) : $name)
		. pfb_feed_info_html("{$category}_{$feed['id']}", $title, $feed['header'], $feed, $offers)
		. ($feed['alternative'] ? $label('default', pfb_text_html('feeds.alternative')) : '')
		. (($feed['status'] ?? '') === 'experimental' ? $label('warning', pfb_text_html('feeds.experimental')) : '')
		. ($languages === [] ? '' : $label('default pfb-languages', htmlspecialchars(implode(', ', $languages))))
		. (isset($feed['donate']) ? ' ' . pfb_feed_link_html($feed['donate'], '<i class="fa-solid fa-cart-plus" role="img" aria-label="' . pfb_text_html('feeds.catalog.donate') . '" title="' . pfb_text_html('feeds.catalog.donate') . '"></i>') : '')
		. '</td><td class="text-nowrap">' . pfb_feed_address_html($feed['url']) . pfb_feed_account_html($feed['register'], '') . '</td><td>' . pfb_feed_method_html($feed['method'] ?? '') . '</td><td>' . pfb_feed_updates_html($feed['update_frequency'] ?? '')
		. '</td><td class="pfb-first">' . match (TRUE) { $first === '' => pfb_feed_unknown_html(), isset($feed['first_published_url']) => pfb_feed_link_html($feed['first_published_url'], $first), default => $first }
		. '</td><td>' . pfb_feed_license_html($feed) . '</td><td class="text-center">' . pfb_feed_commercial_html($feed) . '</td><td>'
		. implode(', ', pfb_feed_use_links($gtype, pfb_feed_uses($feed['id'], $groups))) . '</td><td>'
		. pfb_feeds_add_html($gtype, $feed['id'], $category, pfb_text_html('feeds.catalog.add', ['name' => $title])) . "</td></tr>\n";
}

/**
 * The search, sorting and filters over the feeds of the catalog. pfblockerng_feeds_catalog.js shows them, and adds the licenses and languages of the
 * feeds on the page to their choices.
 */
function pfb_feeds_finder_html(): string {
	$any = ['' => pfb_text('feeds.filter.any')];
	$unknown = ['unknown' => pfb_text('feeds.unknown')];
	$section = new Form_Section(pfb_text('feeds.section.search'));
	$add = static fn(Form_Input $field, string $label, string $data, string $value): Form_Input => $section->addInput($field)->setAttribute('aria-label', $label)->setAttribute($data, $value)->setWidth(5);
	$add(new Form_Input('pfb_find', pfb_text('feed.name.label'), 'search'), pfb_text('feed.name.label'), 'data-find', '');
	foreach ([
		['languages', pfb_text('feeds.filter.language'), $any],
		['license', pfb_text('feeds.license.label'), $any + ['custom' => pfb_text('feeds.license.custom')] + $unknown],
		['commercial', pfb_text('feeds.filter.commercial'), $any + ['yes' => pfb_text('feeds.filter.commercial.yes'), 'no' => pfb_text('feeds.filter.commercial.no')] + $unknown],
		['account', pfb_text('feeds.filter.account'), $any + ['no' => pfb_text('feeds.filter.account.no'), 'yes' => pfb_text('feeds.filter.account.yes')]],
	] as [$fact, $label, $choices]) {
		$add(new Form_Select("pfb_find_{$fact}", $label, '', $choices), $label, 'data-filter', $fact);
	}
	$add(new Form_Select('pfb_find_sort', pfb_text('feeds.sort.label'), 'name', ['name' => pfb_text('feeds.sort.name'), 'first' => pfb_text('feeds.sort.first')]), pfb_text('feeds.sort.label'), 'data-sort', '');
	return "<div class=\"form-horizontal pfb-finder\" hidden>{$section}</div>";
}

/** The feeds that the catalog offers for $gtype, by what they block: a feed is in each of its categories (issue #6106). */
function pfb_feeds_by_category_html(string $gtype): string {
	$offers = array_column(pfb_catalog_offers($gtype), NULL, 'id');
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	$head = '<th>' . implode('</th><th>', [pfb_text_html('feeds.catalog.feed'), pfb_text_html('feed.address.label'), pfb_text_html('feeds.method.label'),
		pfb_text_html('feeds.updated.label'), pfb_text_html('feeds.first_published.label'), pfb_text_html('feeds.license.label')])
		. '</th><th class="text-center">' . implode('</th><th>', [pfb_text_html('feeds.filter.commercial'), pfb_text_html('feed.groups.label'), pfb_text_html('common.actions')]) . '</th>';
	$html = '';
	foreach (pfb_catalog_categories($gtype) as $category) {
		$feeds = array_filter($offers, static fn(array $feed): bool => in_array($category['id'], $feed['categories'] ?? [], TRUE));
		if ($feeds === []) {
			continue;
		}
		$html .= '<details class="list-group-item"><summary><strong>' . htmlspecialchars($category['label'] ?? '') . '</strong> <span class="badge pfb-count">' . count($feeds)
			. '</span><span class="infoblock pfb-cat-info"><span class="alert alert-info" role="note">' . htmlspecialchars($category['description'] ?? '') . "</span></span></summary><div class=\"table-responsive\"><table class=\"table table-striped table-hover table-condensed\"><thead><tr>{$head}</tr></thead><tbody>\n"
			. implode(array_map(static fn(array $feed): string => pfb_feed_offer_html($gtype, $feed, $offers, $groups, $category['id']), $feeds)) . "</tbody></table></div></details>\n";
	}
	return $html === '' ? '<p class="list-group-item">' . pfb_text_html('feeds.catalog.none') . '</p>' : $html;
}

/**
 * The settings of a group of $gtype that take one of several values: the choices of each, and first the default.
 *
 * @param array<string, mixed> $group the stored group, whose gateways stay on offer when they are gone
 * @return array<string, array<int|string, int|string>>
 */
function pfb_group_choices(string $gtype, array $group): array {
	$on = ['enabled' => pfb_text('common.enabled'), 'disabled' => pfb_text('common.disabled')];
	$sort = ['sort' => pfb_text('group.sort.auto'), 'no-sort' => pfb_text('group.sort.manual')];
	if ($gtype === 'dnsbl') {
		return ['action' => ['Disabled' => pfb_text('common.disabled'), 'unbound' => pfb_text('common.enable')], 'sort' => $sort,
			'order' => ['default' => pfb_text('common.default_choice'), 'primary' => pfb_text('group.order.primary')]] + pfb_dnsbl_group_block_choices();
	}
	$protocols = ['any' => pfb_text('rules.protocol.any')] + get_ipprotocols();
	$gateways = pfb_get_gateways(...array_filter([$group['agateway_in'] ?? '', $group['agateway_out'] ?? ''], 'is_string'));
	return ['action' => pfb_rule_action_choices() + ['Exempt' => pfb_text('rules.action.exempt')], 'sort' => $sort, 'aliaslog' => $on, 'stateremoval' => $on,
		'autoproto_in' => $protocols, 'autoproto_out' => $protocols, 'agateway_in' => $gateways, 'agateway_out' => $gateways]
		+ ($gtype === 'ipv4' ? ['suppression_cidr' => ['Disabled' => pfb_text('common.disabled')] + array_combine(range(1, 17), range(1, 17))] : []);
}

/** The check boxes and the names of pfSense aliases among a group's settings. @return array{0: list<string>, 1: list<string>} */
function pfb_group_other_settings(string $gtype): array {
	return $gtype === 'dnsbl' ? [['filter_top1m'], []]
		: [['autoaddrnot_in', 'autoports_in', 'autoaddr_in', 'autonot_in', 'autoaddrnot_out', 'autoports_out', 'autoaddr_out', 'autonot_out'], ['aliasports_in', 'aliasaddr_in', 'aliasports_out', 'aliasaddr_out']];
}

/** The settings that the group editor shows of $group, [] for a new one. @return array<string, string> */
function pfb_group_settings_shown(string $gtype, array $group): array {
	global $pfb;

	$cell = static fn(string $key): string => is_scalar($group[$key] ?? NULL) ? (string) $group[$key] : '';
	[$boxes, $aliases] = pfb_group_other_settings($gtype);
	$shown = [];
	foreach (pfb_group_choices($gtype, $group) as $key => $choices) {
		$shown[$key] = isset($choices[$cell($key)]) ? $cell($key) : (string) array_key_first($choices);
	}
	if ($gtype === 'dnsbl' && isset($group['aliasname'])) {
		[$shown['block_response'], $shown['block_log']] = pfb_dnsbl_block_cells($group, 'logging', (bool) ($pfb['dnsbl_policy_legacy'] ?? FALSE));
	}
	foreach (['aliasname', 'description', ...$aliases] as $key) {
		$shown[$key] = $cell($key);
	}
	foreach ($boxes as $key) {
		$shown[$key] = pfb_cfg_toggle_read($group[$key] ?? '') === PfbToggle::On ? 'on' : '';
	}
	return $shown;
}

/** What is wrong with the firewall rules that the IP group's settings $new ask for: the posted editor, or a stored group. @return list<string> plain texts */
function pfb_group_rule_errors(array $new): array {
	$errors = pfb_adv_alias_field_errors($new);
	$action = $new['action'];
	$on = static fn(string $key): bool => pfb_dnsbl_toggle_enabled($new[$key] ?? '');
	foreach (['in' => [pfb_text('rules.advanced.in.error.protocol'), pfb_text('group.error.invert.in')],
		'out' => [pfb_text('rules.advanced.out.error.protocol'), pfb_text('group.error.invert.out')]] as $dir => [$protocol, $invert]) {
		if (($on("autoports_{$dir}") || $on("autoaddr_{$dir}")) && in_array($new["autoproto_{$dir}"] ?? '', ['', 'any'], TRUE)) {
			$errors[] = $protocol;
		}
		if (!in_array($action, ['Disabled', 'Alias_Native', 'Exempt'], TRUE) && $on("autoaddrnot_{$dir}")) {	// deduplication and reputation would change what the inverted list means
			$errors[] = $invert;
		}
	}
	return [...$errors, ...pfb_permit_inbound_errors($action, $new)];
}

/**
 * Store the posted group editor: the group at the place $rowid when the form was loaded from it, else a new one.
 *
 * @return array{errors: list<string>, rowid: int} plain texts, and the group's place
 */
function pfb_group_save(array $post, string $gtype, int $rowid): array {
	global $pfb;

	[$feeds, $groups] = [pfb_shared_feeds_stored("feeds/{$gtype}", 0), pfb_shared_feeds_stored("feeds/{$gtype}", 1)];
	$names = pfb_group_names($groups);
	$loaded = $post['aliasname_loaded'] ?? NULL;
	if (!is_string($loaded) || ($names[$rowid] ?? '') !== $loaded && $loaded !== '') {
		return ['errors' => [pfb_text('group.error.changed')], 'rowid' => $rowid];
	}
	$at = isset($groups[$rowid]) && $names[$rowid] === $loaded ? $rowid : count($groups);
	$old = is_array($groups[$at] ?? NULL) ? $groups[$at] : [];

	$text = static fn(string $key): string => pfb_sanitize_text(is_scalar($post[$key] ?? NULL) ? (string) $post[$key] : '');
	[$boxes, $aliases] = pfb_group_other_settings($gtype);
	$name = $text('aliasname');
	$new = ['aliasname' => $name, 'description' => $text('description') === '' ? '' : (string) pfb_filter($text('description'), PFB_FILTER_HTML, 'Category_edit')];
	foreach (pfb_group_choices($gtype, $old) as $key => $choices) {
		$new[$key] = isset($choices[$text($key)]) ? $text($key) : (string) array_key_first($choices);
	}
	foreach ($aliases as $key) {
		$new[$key] = $text($key);
	}
	foreach ($boxes as $key) {
		$new[$key] = $text($key) === 'on' ? 'on' : '';
	}

	$others = array_diff_key($names, [$at => TRUE]);
	$renamed = $name !== $loaded;
	$errors = array_values(array_filter([
		in_array($name, ['', '0'], TRUE) ? pfb_text('group.error.name_empty') : '',	// 0: pfb_sync_policy_merge() refuses it
		preg_match('/\W/', $name) === 1 ? pfb_text('group.error.name') : '',
		$gtype !== 'dnsbl' && strlen($name) > 24 ? pfb_text('group.error.name_long', ['count' => '24']) : '',	// pf's limit for the name of a table: pfB_, this and _v4
		$gtype === 'dnsbl' && $renamed && strlen($name) > 128 ? pfb_text('group.error.name_long', ['count' => '128']) : '',	// a Group Policy holds no longer name
		$renamed ? ($gtype === 'dnsbl' ? pfb_dnsbl_group_name_reserved_error($name) : pfb_ip_group_name_reserved_error($name)) : '',
		$name !== '' && in_array($name, preg_replace('/\W/', '', $others), TRUE) ? pfb_text('group.error.name_taken', ['name' => $name]) : '',	// as Core reads them
		$gtype === 'dnsbl' && $new['action'] !== 'unbound' && ($old['action'] ?? '') === 'unbound' ? (string) pfb_policy_dnsbl_group_refusal($loaded) : '',
	]));
	$errors = [...$errors, ...($gtype === 'dnsbl' ? [] : pfb_group_rule_errors($new))];

	$rows = pfb_group_rows_posted($post);
	if ($new['sort'] === 'sort') {	// what is on first, then by name: the order in which Core uses the entries
		$with = ['feeds' => array_column(array_filter($feeds, 'is_array'), NULL, 'id'), 'catalog' => pfb_catalog_feeds($gtype), 'providers' => $gtype === 'dnsbl' ? pfb_category_providers() : []];
		usort($rows, static fn(array $a, array $b): int => $b['state'] <=> $a['state'] ?: strnatcasecmp(pfb_group_entry_name($a, $with), pfb_group_entry_name($b, $with)));
	}
	$items = is_array($old['item'] ?? NULL) ? $old['item'] : [];
	[$new['item'], $feeds, $wrong] = pfb_group_entries($rows, $gtype, $items, $feeds, pfb_list_script_options('ip', pfb_list_scripts_core(), $items));
	$group = $new + array_diff_key($old, ['logging' => 0]);	// issue #6583: the one setting of an earlier version
	$renamed = $renamed && $loaded !== '' && !in_array($loaded, $others, TRUE);	// of a stored pair with one name, the policies and the open failures are not this one's
	$policies = $gtype === 'dnsbl' && $renamed ? ['policy/clients' => pfb_policy_clients_renamed($loaded, $name)] : [];	// Core refuses a policy that names a group which is gone
	$errors = [...$errors, ...$wrong] ?: pfb_feeds_faults($gtype, $feeds, array_replace($groups, [$at => $group]), $policies);
	if ($errors !== []) {
		return ['errors' => $errors, 'rowid' => $rowid];
	}

	if ($gtype === 'dnsbl') {
		pfb_dnsbl_policy_upgrade();	// before the write, or the next upgrade takes the choice made here for an old one (issue #3288)
		$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	}
	if ($policies !== []) {
		pfb_policy_dnsbl_group_renamed($loaded, $name);	// issue #1621: in the write that renames the group
	}
	$errors = pfb_feeds_write($gtype, $feeds, array_replace($groups, [$at => $group]), "Saved the group [ {$name} ]");
	if ($errors === [] && $renamed) {
		pfb_sync_status_close_removed_alias($gtype, $loaded, $pfb['outpostdir']);	// or a failure of the old name stays open for good (issue #1014)
	}
	return ['errors' => $errors, 'rowid' => $at];
}

/**
 * What the open failure $item (pfb_sync_status_open(), and a resource of Core's) is about: a set or a table is a group's, a feed is named
 * by its ID or by its list's name, which for a country or an AS number is its entry's.
 *
 * @return array{0: string, 1: string}|null its name and the address of its page, or NULL when nothing stored has that name
 */
function pfb_failed_item_link(string $item): ?array {
	$stored = static fn(string $gtype, int $part): array => array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", $part), 'is_array');
	if (preg_match('#^feed/(ipv4|ipv6|dnsbl):([\w-]+)$#D', $item, $m) === 1) {
		[, $gtype, $name] = $m;
		$name = $gtype === 'dnsbl' ? $name : preg_replace('/_v[46]$/D', '', $name);
		foreach ($stored($gtype, 0) as $feed) {
			if (in_array($name, [$feed['id'] ?? '', $feed['name'] ?? ''], TRUE)) {
				return [$feed['name'], pfb_feed_url($gtype, $feed['id'])];
			}
		}
		foreach ($stored($gtype, 1) as $row => $group) {
			if (in_array($name, array_column(is_array($group['item'] ?? NULL) ? $group['item'] : [], 'name'), TRUE)) {
				return [$name, pfb_group_url($gtype, $row)];
			}
		}
		return NULL;
	}
	[$prefix, $name, $gtypes] = match (TRUE) {
		preg_match('#^ip-set/(\w+)/(ipv[46])$#D', $item, $m) === 1    => ['pfB_', $m[1], [$m[2]]],
		preg_match('/^pfB_(\w+)_(v[46])$/D', $item, $m) === 1         => ['pfB_', $m[1], ["ip{$m[2]}"]],
		preg_match('/^(pfB_|DNSBL_)(\w+)$/D', $item, $m) === 1        => [$m[1], $m[2], $m[1] === 'pfB_' ? ['ipv4', 'ipv6'] : ['dnsbl']],
		default                                                       => ['', '', []],
	};
	foreach ($gtypes as $gtype) {
		foreach ($stored($gtype, 1) as $row => $group) {
			if (($group['aliasname'] ?? '') === $name) {
				return ["{$prefix}{$name}", pfb_group_url($gtype, $row)];
			}
		}
	}
	return NULL;
}

/** @return array<int, array<string, mixed>> the Custom Sources that the group at $row has on, for DNSBL those of domains with the action $use, by their place among the feeds */
function pfb_custom_sources_of(string $gtype, int $row, string $use = 'Deny'): array {
	$group = pfb_shared_feeds_stored("feeds/{$gtype}", 1)[$row] ?? NULL;
	$on = array_column(array_filter(is_array($group) && is_array($group['item'] ?? NULL) ? $group['item'] : [], static fn(mixed $i): bool => is_array($i)
		&& ($i['kind'] ?? '') === 'feed' && ($i['state'] ?? '') !== 'Disabled' && ($gtype !== 'dnsbl' || pfb_entry_action($i) === $use)), 'feed');
	return array_filter(pfb_shared_feeds_stored("feeds/{$gtype}", 0), static fn(mixed $f): bool => is_array($f) && isset($f['text'])
		&& !in_array($f['content'] ?? '', PFB_FEED_CONTENTS, TRUE) && in_array($f['id'] ?? '', $on, TRUE));
}

/** @return list<string> the Custom Sources of $gtype by the names that the IP logs have them under */
function pfb_custom_source_lists(string $gtype): array {
	static $lists = [];	// a page asks for each of its rows
	$feeds = pfb_shared_feeds_stored("feeds/{$gtype}", 0);
	if (($lists[$gtype][0] ?? NULL) !== $feeds) {
		$typed = array_filter($feeds, static fn(mixed $f): bool => is_array($f) && isset($f['text']));
		$lists[$gtype] = [$feeds, array_map(static fn(string $name): string => "{$name}_" . substr($gtype, 2), array_column($typed, 'name'))];
	}
	return $lists[$gtype][1];
}

/**
 * What the Alerts page can add an entry to: each group of an IP $gtype with an action of the kind $use, or each DNSBL group that Baseline, or the Group Policy $policy, uses, with its
 * sources for $use: to Permit, one that has any or that is the user's own; to Deny, one that is empty or that blocks something. `options` has
 * `<list>:<source>` for each source of a group and `<list>:+` for a new one, `data` each line of the group's sources by the entry as the logs have it.
 *
 * @return array<string, array<mixed>> array{group: int, sources: array<string, string>, data: array<string, string>} by the list's name, and options
 */
function pfb_custom_sources(string $gtype, ?string $use = NULL, string $policy = ''): array {
	$use ??= $gtype === 'dnsbl' ? 'Deny' : 'Permit';
	$lists = $options = [];
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	foreach ($gtype === 'dnsbl' ? array_intersect_key($groups, pfb_whitelist_groups($policy)) : $groups as $row => $group) {
		$action = is_array($group) ? $group['action'] ?? NULL : NULL;
		if (!pfb_group_action_valid($action, $gtype) || $action !== 'unbound' && !str_contains($action, $use)) {
			continue;
		}
		$list = $use === 'Exempt' ? "Exempt_{$group['aliasname']}" : ($gtype === 'dnsbl' ? "DNSBL_{$group['aliasname']}" : "pfB_{$group['aliasname']}_" . substr($gtype, 2));
		$sources = pfb_custom_sources_of($gtype, $row, $use);
		if ($gtype === 'dnsbl' && $sources === []) {
			$actions = array_unique(array_map('pfb_entry_action', array_filter(is_array($group['item'] ?? NULL) ? $group['item'] : [], 'is_array')));
			if ($use === 'Permit' ? $actions !== ['Permit'] || preg_match('/^' . pfb_own_list_name($gtype, $use) . '(_\d+)?$/D', $group['aliasname']) !== 1
				: $actions !== [] && !in_array('Deny', $actions, TRUE)) {
				continue;
			}
		}
		$data = [];
		foreach ($sources as $source) {
			if ($gtype === 'dnsbl') {
				$data += pfb_custom_source_domains($source['text']);
				continue;
			}
			foreach (pfb_text_area_decode($source['text'], TRUE, TRUE, TRUE) as $line) {	// issue #1782: a name in its ASCII form, as the logs have it
				$data[trim($line[0])] ??= trim(implode(' ', $line)) . "\r\n";
			}
		}
		$names = array_column($sources, 'name', 'id');
		$lists[$list] = ['group' => $row, 'sources' => $names, 'data' => $data];
		$options = [...$options, ...array_map(static fn(string $name): string => "{$list}:{$name}", [...array_values($names), '+'])];
	}
	return $lists + ['options' => $options];
}

/**
 * What the Alerts page says beside an option of $lists (pfb_custom_sources()): that it makes a new Custom Source, or which other groups use
 * the source too, as an entry changes them as well.
 *
 * @return array<string, string> by the option
 */
function pfb_custom_source_notes(string $gtype, array $lists): array {
	$notes = [];
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	foreach ($lists['options'] as $option) {
		[$list, $source] = pfb_custom_source_posted($option);
		if ($source === '+') {
			$notes[$option] = pfb_text('feed.text.new');
			continue;
		}
		$id = array_search($source, $lists[$list]['sources'] ?? [], TRUE);
		$others = is_string($id) ? array_diff_key(pfb_feed_uses($id, $groups), [$lists[$list]['group'] => 0]) : [];
		if ($others !== []) {
			$notes[$option] = pfb_text('feed.text.shared', ['groups' => implode(', ', array_column($others, 'name'))]);
		}
	}
	return $notes;
}

/** The user's own list of $gtype for $use, Exempt, or Permit or Deny for DNSBL: the name of its Custom Source and of the group that has it. */
function pfb_own_list_name(string $gtype, string $use): string {
	return array_key_first(array_filter(PFB_USER_LISTS + PFB_USER_BLOCKS, static fn(array $list): bool => $list['gtype'] === $gtype && $list['use'] === $use && !isset($list['content'])));
}

/**
 * The groups of $gtype for $use, as pfb_custom_sources() has them (issue #6162). `options` is what the page asks about: nothing when one Custom
 * Source fits, which is then the user's own list. One that is missing is an option too. `default` is the group of that list.
 */
function pfb_own_lists(string $gtype, string $use): array {
	$lists = pfb_custom_sources($gtype, $use);
	$name = ($gtype === 'dnsbl' ? 'DNSBL_' : 'Exempt_') . pfb_own_list_name($gtype, $use);
	$default = array_values(preg_grep("/^{$name}(_\d+)?$/D", array_keys($lists)))[0] ?? '';
	$sources = count(array_merge(...array_values(array_column($lists, 'sources'))));
	if ($default === '') {
		array_unshift($lists['options'], "{$name}:+");
	}
	if ($sources + (int) (($lists[$default]['sources'] ?? []) === []) < 2) {
		$lists['options'] = [];
	}
	return $lists + ['default' => $default];
}

/**
 * Add $line to the Custom Source that $option names, an option of pfb_own_lists(), or '' for the user's own list, which is made when it is
 * missing. The caller writes the configuration.
 *
 * @return string the source's name, or '' when there is no such source, or several without an option, or when that takes no domain of $line
 */
function pfb_own_list_add(string $gtype, string $use, string $option, string $line, array &$refused = []): string {
	$lists = pfb_own_lists($gtype, $use);
	$name = pfb_own_list_name($gtype, $use);
	$new = ($gtype === 'dnsbl' ? 'DNSBL_' : 'Exempt_') . $name;
	if ($option === "{$new}:+" && !isset($lists[$new])) {	// from a page that was open before the list was made
		$option = '';
	}
	[$list, $source] = $option === '' ? [$lists['default'], ''] : pfb_custom_source_posted($option);
	if (isset($lists[$list]['group'])) {
		return pfb_custom_source_add($gtype, $lists[$list]['group'], $source, $line, $use, $refused);
	}
	if ($option !== '') {
		return '';
	}
	$made = pfb_user_list_made("{$line}\r\n", TRUE, $name, pfb_shared_feeds_stored("feeds/{$gtype}", 0), pfb_shared_feeds_stored("feeds/{$gtype}", 1), [], FALSE);
	config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . '/config', $made['feeds']);
	config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config', $made['groups']);
	return $made['name'];
}

/** @return array<int, string> the DNSBL groups that Baseline uses, by their place: those that are on and that it does not leave out; or those that the Group Policy with the ID $policy uses */
function pfb_whitelist_groups(string $policy = ''): array {
	$groups = array_filter(pfb_shared_feeds_stored('feeds/dnsbl', 1), static fn(mixed $g): bool => is_array($g) && ($g['action'] ?? '') === 'unbound');
	$names = array_map(static fn(array $g): string => $g['aliasname'] ?? '', $groups);
	$clients = pfb_core_policy_clients_settings();
	return $policy === '' ? array_diff($names, array_column($clients['policyOnlyGroups'], 'group'))
		: array_intersect($names, array_column(array_column($clients['policies'], 'dnsblGroups', 'id')[$policy] ?? [], 'group'));
}

/**
 * What "+" can add a domain to for the clients of the Group Policy $policy (issue #6111), each option of pfb_custom_sources() with its note: the policy's Custom
 * Sources on Permit, with who else gets what they allow, and a new one that only this policy uses. Empty when there is nothing to ask: the policy has no such
 * source, or one that nothing else uses.
 *
 * @return array<string, string>
 */
function pfb_policy_permit_choices(string $policy): array {
	$lists = pfb_custom_sources('dnsbl', 'Permit', $policy);
	$notes = pfb_custom_source_notes('dnsbl', $lists);
	$users = pfb_permit_users($policy);
	unset($lists['options']);
	$choices = [];
	foreach ($lists as $list => $of) {
		foreach ($of['sources'] as $id => $name) {
			$choices["{$list}:{$name}"] = trim(($notes["{$list}:{$name}"] ?? '') . ' ' . pfb_permit_audience([$id], $users));
		}
	}
	return $choices === [] || $choices === [array_key_first($choices) => ''] ? []
		: $choices + ['DNSBL_' . (pfb_policy_own_groups($policy)[0] ?? pfb_policy_group_name($policy)) . ':+' => pfb_text('feed.text.new')];
}

/** The Custom Sources on Permit of Baseline, or of the Group Policy $policy. @return array<int, array<string, mixed>> by their place among the feeds */
function pfb_permit_sources(string $policy): array {
	return array_replace([], ...array_map(static fn(int $row): array => pfb_custom_sources_of('dnsbl', $row, 'Permit'), array_keys(pfb_whitelist_groups($policy))));
}

/** The names of Baseline and the Group Policies but $policy, by ID, '' for Baseline's. @return array<string, string> */
function pfb_policy_others(string $policy): array {
	return array_diff_key(['' => pfb_text('policy.baseline.name')] + pfb_policy_names(), [$policy => '']);
}

/** The IDs of the Custom Sources on Permit of Baseline and of each Group Policy but $policy. @return array<string, list<string>> by its ID, '' for Baseline */
function pfb_permit_users(string $policy): array {
	$others = array_keys(pfb_policy_others($policy));
	return array_combine($others, array_map(static fn(int|string $of): array => array_column(pfb_permit_sources((string) $of), 'id'), $others));
}

/** Which of $users, a pfb_permit_users(), get what the Custom Sources $ids allow, as a note; '' for nobody. */
function pfb_permit_audience(array $ids, array $users): string {
	$names = array_intersect_key(['' => pfb_text('policy.baseline.name')] + pfb_policy_names(), array_filter($users, static fn(array $uses): bool => array_intersect($ids, $uses) !== []));
	return $names === [] ? '' : pfb_text('feed.text.also_allows', ['names' => implode(', ', $names)]);
}

/** The DNSBL groups that are on and that only the Group Policy $policy uses. @return list<string> */
function pfb_policy_own_groups(string $policy): array {
	return array_values(array_diff(pfb_whitelist_groups($policy), ...array_map(static fn(int|string $of): array => pfb_whitelist_groups((string) $of), array_keys(pfb_policy_others($policy)))));
}

/** pfb_permit_audience() of the Custom Sources that lose a line when the trash can takes $entry, one of pfb_whitelisted($policy), out of the policy's. */
function pfb_policy_entry_audience(string $policy, string $entry): string {
	$forms = pfb_whitelist_forms($entry, $entry[0] === '.');
	$sources = array_filter(pfb_permit_sources($policy), static fn(array $s): bool => pfb_custom_source_without('dnsbl', $s['text'], $forms, 'Permit') !== $s['text']);
	return pfb_permit_audience(array_column($sources, 'id'), pfb_permit_users($policy));
}

/** A name for a DNSBL group of the Group Policy $policy alone: no group has it, and no policy still refers to one that had it. */
function pfb_policy_group_name(string $policy): string {
	$name = rtrim('Allow_' . trim((string) preg_replace('/\W+/', '_', pfb_policy_names()[$policy] ?? ''), '_'), '_');
	$clients = pfb_core_policy_clients_settings();
	$referred = array_column(array_merge($clients['policyOnlyGroups'], ...array_column($clients['policies'], 'dnsblGroups')), 'group');
	return pfb_feed_free_name(substr($name, 0, PFB_FEED_NAME_MAX - 7), [...array_column(pfb_shared_feeds_stored('feeds/dnsbl', 1), 'aliasname'), ...$referred]);
}

/**
 * Add $line to the Custom Source that $option names, one of pfb_policy_permit_choices(), or '' where that has none. Without a DNSBL group of its own the policy
 * gets a new one for a new source. The caller writes the configuration.
 *
 * @return string as pfb_own_list_add()
 */
function pfb_policy_permit_add(string $policy, string $option, string $line, array &$refused = []): string {
	$choices = pfb_policy_permit_choices($policy);
	if ($option === '' ? $choices !== [] : !isset($choices[$option])) {
		return '';
	}
	$lists = pfb_custom_sources('dnsbl', 'Permit', $policy);
	$option = $option !== '' ? $option : (string) current(preg_grep('/:\w+$/D', $lists['options']));
	[$list, $source] = pfb_custom_source_posted($option);
	if ($source !== '' && $source !== '+') {
		return pfb_custom_source_add('dnsbl', $lists[$list]['group'], $source, $line, 'Permit', $refused);
	}
	$own = pfb_policy_own_groups($policy)[0] ?? NULL;
	if ($own === NULL) {
		$own = pfb_policy_group_name($policy);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', [...pfb_shared_feeds_stored('feeds/dnsbl', 1),
			['aliasname' => $own, 'description' => '', 'action' => 'unbound', 'sort' => 'no-sort', 'block_response' => 'default', 'block_log' => 'default', 'order' => 'default', 'filter_top1m' => '', 'item' => []]]);
		$clients = pfb_core_policy_clients_settings();
		pfb_policy_clients_put($clients, ['policyOnlyGroups' => [...$clients['policyOnlyGroups'], ['group' => $own]],
			'policies' => array_map(static fn(array $p): array => $p['id'] === $policy ? ['dnsblGroups' => [...$p['dnsblGroups'], ['group' => $own]]] + $p : $p, $clients['policies'])] + $clients);
	}
	return pfb_custom_source_add('dnsbl', array_search($own, pfb_whitelist_groups($policy), TRUE), '+', $line, 'Permit', $refused);
}

/** The entry of a line of a Custom Source of domains, in lower case and as punycode: a rule `||<domain>^`, or `<domain>^`, as `.<domain>`, and the first behind an address without that. */
function pfb_custom_source_domain(string $line): string {
	$entry = preg_replace(['/(^|[ \t]+)#.*$/', '/^[\da-f.:]*[.:][\da-f.:]*[ \t]+([^ \t]+).*$/i', '/\.$/D', '/^(?:\|\|)?([^|^\/]+)\^$/D'], ['', '$1', '', '.$1'], trim(pfb_sanitize_text_area($line)));
	return strtolower(ctype_print($entry) ? $entry : pfb_idn_to_ascii_wildcard($entry));
}

/** @return array<string, string> each line of the stored $text of a Custom Source of domains by its entry, pfb_custom_source_domain() */
function pfb_custom_source_domains(string $text): array {
	$data = [];
	foreach (preg_split('/\r\n|\r|\n/', (string) base64_decode($text)) as $line) {	// \R also cuts at the byte 0x85, a part of letters such as ą
		$entry = pfb_custom_source_domain($line);
		if ($entry !== '') {
			$data[$entry] ??= trim($line) . "\r\n";
		}
	}
	return $data;
}

/** @return array<string, string> what the user's Custom Sources on Permit allow in Baseline, or in the Group Policy $policy, as pfb_custom_source_domains() has it */
function pfb_whitelisted(string $policy = ''): array {
	$data = [];
	foreach (array_keys(pfb_whitelist_groups($policy)) as $row) {
		foreach (pfb_custom_sources_of('dnsbl', $row, 'Permit') as $source) {
			$data += pfb_custom_source_domains($source['text']);
		}
	}
	return $data;
}

/** The entry of $data (pfb_whitelisted()) that allows $domain: its own, which stands for its `www.` too, or its `.<domain>`, or, with $above, the nearest `.<domain>` of one above it; '' for none. */
function pfb_whitelist_entry(string $domain, array $data, bool $above = TRUE): string {
	$domain = strtolower($domain);
	$name = pfb_alerts_whitelist_name($domain);
	foreach ([$name, "www.{$name}", ".{$domain}"] as $entry) {
		if (isset($data[$entry])) {
			return $entry;
		}
	}
	for ($from = ".{$name}"; $from !== FALSE; $from = $above ? strstr(substr($from, 1), '.') : FALSE) {
		if (isset($data[$from])) {
			return $from;
		}
	}
	return '';
}

/** Every form of $domain that the trash can takes out of a Custom Source on Permit, as pfb_whitelist_remove() has its arguments. @return list<string> */
function pfb_whitelist_forms(string $domain, bool $below): array {
	$name = str_starts_with($domain, '.') ? strtolower(substr($domain, 1)) : pfb_alerts_whitelist_name(strtolower($domain));
	return [$name, "www.{$name}", ...($below ? [".{$name}", '.' . strtolower(ltrim($domain, '.'))] : [])];
}

/**
 * Take $domain, which can be the entry `.<domain>`, with its `www.`, and with $below what is below it too, out of every Custom Source that allows it in Baseline, or in the Group Policy $policy, and the CNAME targets that "+" added for it.
 * The caller writes the configuration.
 *
 * @return list<string> the sources that had one, as pfb_custom_source_remove() has them
 */
function pfb_whitelist_remove(string $domain, bool $below, string $policy = ''): array {
	$entries = pfb_whitelist_forms($domain, $below);
	$changed = [];
	if (array_intersect_key(pfb_whitelisted($policy), array_flip($entries)) === []) {	// the CNAME targets stay with an entry that stays
		return $changed;
	}
	foreach (array_keys(pfb_whitelist_groups($policy)) as $row) {
		$changed = [...$changed, ...pfb_custom_source_remove('dnsbl', $row, $entries, 'Permit')];
	}
	return array_values(array_unique($changed));
}

/** What the page adds when a Custom Source on Permit still allows $domain, as stored now, which can be the entry `.<domain>`; '' when none does. */
function pfb_whitelist_still(string $domain, string $policy = ''): string {
	$name = strtolower(ltrim($domain, '.'));
	$entry = pfb_whitelist_entry($name, pfb_whitelisted($policy));
	return $entry === '' ? '' : ' ' . pfb_text('reports.whitelist.still', ['domain' => $name, 'entry' => $entry]);
}

/** Whether the DNSBL feed $name blocks what is below a domain by itself, whatever Wildcard Blocking says: a Custom Source. */
function pfb_feed_blocks_below(string $name): bool {
	foreach (pfb_shared_feeds_stored('feeds/dnsbl', 0) as $feed) {
		if (is_array($feed) && ($feed['name'] ?? '') === $name) {
			return isset($feed['text']);
		}
	}
	return FALSE;
}

/** The number of entries in the Custom Sources of the Exempt groups that are on, for the widget. */
function pfb_exempt_count(): int {
	$count = 0;
	foreach (array_keys(PFB_EXEMPT_NAMES) as $gtype) {
		$count += array_sum(array_map(count(...), array_column(pfb_custom_sources($gtype, 'Exempt'), 'data')));
	}
	return $count;
}

/** The most specific entry of $lists (pfb_own_lists()) that has $ip. @return ?array{string, string} the entry and its line, or NULL */
function pfb_exempt_entry(string $ip, array $lists): ?array {
	$lines = array_map(rtrim(...), array_merge(...array_values(array_map(static fn(array $data): array => array_values($data), array_column($lists, 'data')))));
	$line = pfb_ip_covering_entry($ip, $lines);
	return $line === NULL ? NULL : [strtok($line, ' '), $line];
}

/** One posted option of pfb_custom_sources(). @return array{0: string, 1: string} the list and the source, `+` for a new one, each '' for none */
function pfb_custom_source_posted(mixed $option): array {
	return is_string($option) && preg_match('/^(\w+)(?::(\w+|\+))?$/D', $option, $m) === 1 ? [$m[1], $m[2] ?? ''] : ['', ''];
}

/**
 * Add $line to the Custom Source $source of the group at $row, which needs no name when it is the only one. `+`, or a group without one, makes a new one.
 * `.<domain>`, with its subdomains, goes into a list of Adblock rules as `||<domain>^`: that has no leading dot, and Core takes `<domain>^` only for some names.
 * The caller writes the configuration.
 *
 * @param array<string, string> $refused why, by the name: those of $line that such a list does not take, as Core refuses the next save of its text. A CNAME target
 *   is left out, and the domain itself stops it all.
 * @return string the source's name, or '' when the group has several and $source names none of them, or does not take the domain
 */
function pfb_custom_source_add(string $gtype, int $row, string $source, string $line, string $use = 'Deny', array &$refused = []): string {
	$feeds = 'installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . '/config';
	$group = 'installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . "/config/{$row}";
	$items = config_get_path("{$group}/item");
	$items = is_array($items) ? $items : [];
	$names = [...array_column(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'name'), ...array_column($items, 'name')];
	$sources = array_map(static fn(array $f): string => $f['name'], pfb_custom_sources_of($gtype, $row, $use));
	if ($sources === [] || $source === '+') {
		$new = ['id' => pfb_feed_id_new(), 'name' => pfb_feed_free_name(substr(config_get_path("{$group}/aliasname"), 0, PFB_FEED_NAME_MAX - 7) . '_custom', $names),
			'text' => base64_encode("{$line}\r\n"), 'state' => 'Enabled', 'cron' => 'Weekly'];
		config_set_path($feeds, [...pfb_shared_feeds_stored("feeds/{$gtype}", 0), $new]);
		config_set_path("{$group}/item", [...$items, ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $new['id']] + ($gtype === 'dnsbl' ? ['action' => $use] : [])]);
		return $new['name'];
	}
	$at = count($sources) === 1 && $source === '' ? array_key_first($sources) : array_search($source, $sources, TRUE);
	if ($at === FALSE) {
		return '';
	}
	$text = rtrim((string) base64_decode(config_get_path("{$feeds}/{$at}/text", '')), "\r\n");
	if ($gtype === 'dnsbl' && pfb_custom_text_is_adblock($text)) {
		$taken = [];
		foreach (preg_split('/\r\n|\r|\n/', preg_replace('/^\.([^ \r\n]+)/', '||$1^', $line)) as $new) {
			$name = strtok($new, ' ');
			if (str_starts_with($name, '||') || preg_match('/_|(^|\.)-|-(\.|$)/D', $name) !== 1) {
				$taken[] = $new;
				continue;
			}
			$refused[$name] = pfb_text('reports.error.adblock_name', ['source' => $sources[$at]]);
			if (!str_contains($new, ' # CNAME for (')) {
				return '';
			}
		}
		if ($taken === []) {
			return $sources[$at];
		}
		$line = implode("\r\n", $taken);
	}
	config_set_path("{$feeds}/{$at}/text", base64_encode(($text === '' ? '' : "{$text}\r\n") . "{$line}\r\n"));
	return $sources[$at];
}

/**
 * The stored $text of a Custom Source without the lines of $entries, as pfb_custom_sources() has them. One of DNSBL to Permit also loses the CNAME targets
 * that "+" added for the first of $entries.
 *
 * @param list<string> $entries
 */
function pfb_custom_source_without(string $gtype, string $text, array $entries, string $use): string {
	$target = '/^[ \t]*[^ \t#]+[ \t]+#[ \t]*CNAME for \(' . preg_quote($entries[0], '/') . '\)/i';	// the former page stored it in lower case
	$lines = preg_split('/(?<=\n)/', (string) base64_decode($text));
	$kept = array_filter($lines, static fn(string $l): bool => !in_array($gtype === 'dnsbl' ? pfb_custom_source_domain($l) : trim(pfb_text_area_decode(base64_encode($l), TRUE, TRUE, TRUE)[0][0] ?? ''), $entries, TRUE)
		&& ($use !== 'Permit' || preg_match($target, $l) !== 1));
	return $kept === $lines ? $text : base64_encode(implode('', $kept));
}

/**
 * Take the lines of $entries out of every Custom Source of the group at $row, as pfb_custom_source_without() does. The caller writes the configuration.
 *
 * @param list<string> $entries
 * @return list<string> the sources that had one: the name of each, and which other groups it changes too
 */
function pfb_custom_source_remove(string $gtype, int $row, array $entries, string $use = 'Deny'): array {
	$changed = [];
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	foreach (pfb_custom_sources_of($gtype, $row, $use) as $at => $source) {
		$text = pfb_custom_source_without($gtype, $source['text'], $entries, $use);
		if ($text !== $source['text']) {
			config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . "/config/{$at}/text", $text);
			$others = array_column(array_diff_key(pfb_feed_uses($source['id'], $groups), [$row => 0]), 'name');
			$changed[] = $source['name'] . ($others === [] ? '' : ' ' . pfb_text('feed.text.shared', ['groups' => implode(', ', $others)]));
		}
	}
	return $changed;
}

/** The choices of the DNSBL Category page. @return array<string, array<string, string>> */
function pfb_category_choices(): array {
	return ['blacklist_enable' => ['Disable' => pfb_text('common.disable'), 'Enable' => pfb_text('common.enable')],
		'blacklist_lang' => ['EN' => pfb_text('common.language.english'), 'DE' => pfb_text('common.language.german'), 'FR' => pfb_text('common.language.french'), 'IT' => pfb_text('common.language.italian'),
			'NL' => pfb_text('common.language.dutch'), 'PT' => pfb_text('common.language.portuguese'), 'ES' => pfb_text('common.language.spanish'), 'RU' => pfb_text('common.language.russian')],
		'blacklist_freq' => pfb_feed_frequencies(FALSE)];
}

/** The names of the DNSBL groups that are on and have a category of $provider that is on. @return array<int, string> by the group's place */
function pfb_category_provider_uses(string $provider): array {
	$uses = [];
	foreach (pfb_shared_feeds_stored('feeds/dnsbl', 1) as $rowid => $group) {
		$on = is_array($group) && ($group['action'] ?? '') === 'unbound' && is_array($group['item'] ?? NULL)
			? array_filter($group['item'], static fn(mixed $i): bool => is_array($i) && ($i['provider'] ?? '') === $provider && ($i['state'] ?? '') === 'Enabled') : [];
		if ($on !== []) {
			$uses[$rowid] = (string) ($group['aliasname'] ?? '');
		}
	}
	return $uses;
}

/** Store the posted DNSBL Category page. @return list<string> what is wrong, as plain texts */
function pfb_category_settings_save(array $post): array {
	$path = 'installedpackages/pfblockerngblacklist';
	$old = PfbConfig::readSection($path);
	$text = static fn(string $key): string => is_string($post[$key] ?? NULL) ? $post[$key] : '';
	$providers = pfb_category_providers();
	$new = [];
	foreach (pfb_category_choices() as $key => $choices) {
		$new[$key] = isset($choices[$text($key)]) ? $text($key) : (string) array_key_first($choices);
	}
	$new['blacklist_selected'] = implode(',', array_intersect(array_keys($providers), array_filter((array) ($post['blacklist_selected'] ?? []), 'is_string')));
	$errors = $again = [];
	$stored = array_column(array_filter(is_array($old['item'] ?? NULL) ? $old['item'] : [], 'is_array'), NULL, 'xml');
	foreach ($providers as $id => $provider) {
		$item = array_map(static fn(string $v): string => (string) pfb_filter($v, PFB_FILTER_HTML, 'Blacklist category'),
			['title' => $provider['title'], 'xml' => $id, 'feed' => $provider['feed'], 'size' => $provider['size']]);
		$item['feed'] = htmlspecialchars_decode($item['feed']);	// Core requests it as it is
		if ($provider['login']) {
			$password = pfb_sync_filter_password($text("blacklist_{$id}_password"));
			if ($password !== pfb_sync_filter_password($text("blacklist_{$id}_password_confirm"))) {
				$errors[] = pfb_text('category.error.password', ['provider' => $provider['title']]);
			}
			if (preg_match('/^\P{C}*$/Du', $password) !== 1) {
				$errors[] = pfb_text('category.error.password_characters', ['provider' => $provider['title']]);
			}
			$username = pfb_sync_filter_password($text("blacklist_{$id}_username"));
			if (preg_match('/^\P{C}*$/Du', $username) !== 1) {
				$errors[] = pfb_text('category.error.username_characters', ['provider' => $provider['title']]);
			}
			$kept = (string) ($stored[$id]['password'] ?? '');
			if ($password !== ($kept === '' ? '' : DMYPWD)) {	// not compared with the stored one: the answer would tell
				$again = [pfb_text('category.error.password_again')];	// a refused save shows the stored password
			}
			$item += ['username' => $username, 'password' => $password === DMYPWD ? $kept : $password];
		}
		$new['item'][] = $item;
	}
	$policies = pfb_core_policy_clients_settings()['policies'];
	foreach (array_diff(pfb_category_providers_on($old), pfb_category_providers_on($new)) as $id) {
		foreach (pfb_category_provider_uses($id) as $group) {
			$using = array_filter($policies, static fn(array $p): bool => in_array($group, array_column($p['dnsblGroups'], 'group'), TRUE));
			if ($using !== []) {
				$errors[] = pfb_text('category.error.in_policy', ['provider' => $providers[$id]['title'] ?? $id, 'group' => $group, 'policies' => implode(', ', array_column($using, 'name'))]);
			}
		}
	}
	if ($errors !== []) {
		return [...$errors, ...$again];
	}
	config_set_path($path, $new + $old);
	if (pfb_dns_config_write_failed(write_config('[ pfBlockerNG ] save DNSBL Category settings'))) {
		return [pfb_text('common.error.not_written'), ...$again];
	}
	pfb_core_settings_changed(NULL, TRUE);
	pfb_mark_pending_changes();	// applies on the next Update, not on save
	return [];
}
