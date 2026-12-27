<?php
/*
 * pfblockerng_feeds.inc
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
// The stored feeds and groups (issue #6119): a feed exists once, by its ID, and groups refer to it. A group's `item` is the list of its
// entries, each a feed, a country, an AS number or a category: pfSense reads an element as a list only by its name, and `item` is one.

const PFB_FEEDS_SECTIONS = ['ipv4' => 'pfblockerngfeedsv4', 'ipv6' => 'pfblockerngfeedsv6', 'dnsbl' => 'pfblockerngfeedsdnsbl'];
const PFB_GROUPS_SECTIONS = ['ipv4' => 'pfblockernggroupsv4', 'ipv6' => 'pfblockernggroupsv6', 'dnsbl' => 'pfblockernggroupsdnsbl'];
/** The sections of earlier versions, whose groups have their feeds as rows. Only pfb_feeds_convert() reads them. */
const PFB_FEEDS_FORMER_SECTIONS = ['ipv4' => 'pfblockernglistsv4', 'ipv6' => 'pfblockernglistsv6', 'dnsbl' => 'pfblockerngdnsbl'];
/** The cells of a feed that say when it is downloaded, which a group had. */
const PFB_FEED_SCHEDULE_CELLS = ['cron', 'schedule_override', 'schedule_weekday', 'schedule_hour', 'schedule_minute'];
/** The cells that a group had and a stored group of today has not. */
const PFB_FEEDS_FORMER_GROUP_CELLS = ['row', 'custom', 'whois_convert', 'srcint', 'dow', 'infolists', ...PFB_FEED_SCHEDULE_CELLS, ...PFB_FEED_SCRIPT_CELLS];

/** A new ID for a feed: a UUID of version 4. */
function pfb_feed_id_new(): string {
	$bytes = random_bytes(16);
	$bytes[6] = chr(ord($bytes[6]) & 0x0f | 0x40);
	$bytes[8] = chr(ord($bytes[8]) & 0x3f | 0x80);
	return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
}

/**
 * The feed of the catalog's $feeds (pfb_catalog_feeds()) that a stored $row of an earlier version is, or NULL. Only here does an address or
 * a name say so, in this order:
 * 1. the feed that the row names by its former ID (`legacy_id`);
 * 2. the feed that has its address, or that has it when a former address, http for https, a key and a login do not count; of several such
 *    feeds, the one with its name, former or of today;
 * 3. the feed whose former ID is its name.
 */
function pfb_feed_catalog_match(array $row, array $feeds): ?array {
	$text = static fn(string $key): string => is_string($row[$key] ?? NULL) ? $row[$key] : '';
	[$former, $url, $name] = [$text('catalog_feed'), $text('url'), strtolower($text('header'))];
	$by_former_id = static fn(string $id): array => $id === '' ? [] : array_filter($feeds, static fn(array $feed): bool => in_array($id, [$feed['id'], $feed['legacy_id'] ?? ''], TRUE));
	if (($named = $by_former_id($former)) !== []) {
		return reset($named);
	}
	$bare = static fn(string $url): string => preg_replace('~^https?://~', '', $url);
	$at = static fn(array $feed): bool => array_filter([$feed['url'], ...$feed['past_urls'] ?? []],
		static fn(string $known): bool => $bare(pfb_catalog_feed_url($url, $known)) === $bare($known)) !== [];
	$found = $url === '' ? [] : (array_filter($feeds, static fn(array $feed): bool => $feed['url'] === $url) ?: array_filter($feeds, $at));
	$named = $found === [] ? $by_former_id($name)
		: array_filter($found, static fn(array $feed): bool => in_array($name, [$feed['legacy_id'] ?? '', strtolower($feed['header'])], TRUE));
	return reset($named) ?: reset($found) ?: NULL;
}

/** Whether a stored $row downloads and reads exactly what the catalog's $feed says: a key filled in to its address changes nothing. */
function pfb_feed_is_catalogs(array $row, array $feed): bool {
	$cells = pfb_feed_source_cells($row);
	if (str_contains($feed['url'], '_API_KEY_')) {
		$cells['url'] = pfb_catalog_feed_url($cells['url'] ?? '', $feed['url']);
	}
	return $row['format'] === 'auto' && ($row['script_pre'] ?? '') === ($feed['script'] ?? '') && $cells == pfb_feed_source_cells(pfb_catalog_feed_row($feed));
}

/**
 * What a typed text of an earlier version (a Custom List, a Whois or an ASN source) becomes (issue #6130). A line that does nothing there is
 * kept as a comment, so that the conversion blocks nothing new: with $names (Enable Domain/AS) an address that is no single one of the
 * list's family, else every line but the family's addresses, networks and ranges. The text of a DNSBL group stays as it is.
 *
 * @return array{0: list<string>, 1: string, 2: bool, 3: bool} its AS numbers (`AS<number>`), each once; the text without them; whether it
 *   has a domain name to look up; whether a line became a comment
 */
function pfb_custom_text_split(string $text, string $gtype, bool $names): array {
	if ($gtype === 'dnsbl') {
		return [[], $text, FALSE, FALSE];
	}
	$own = $gtype === 'ipv4' ? 'validate_ipv4' : 'validate_ipv6';
	$asns = $lines = [];
	$looked_up = $off = FALSE;
	foreach (explode("\n", str_replace("\r", '', $text)) as $line) {
		[$value, $note] = array_pad(explode('#', $line, 2), 2, NULL);
		if (trim($value) === '') {
			$lines[] = $line;
			continue;
		}
		$entries = $names ? array_values(array_filter(array_map('trim', explode(',', $value)), static fn(string $v): bool => $v !== '')) : [trim($value)];
		foreach ($entries as $entry) {
			$kept = count($entries) === 1 ? $line : $entry;
			$asn = str_ireplace(['A', 'S'], '', $entry);	// as Core reads it: an AS number is what has no dot
			if ($names && preg_match('/^[1-9]\d{0,9}$/D', $asn) === 1) {
				$asns["AS{$asn}"] = "AS{$asn}";
				if ($note !== NULL) {
					$lines[] = "# {$kept}";
				}
				continue;
			}
			$ends = $names ? [$entry] : explode('-', $entry, 2);
			$address = array_filter($ends, static fn(string $end): bool => $own(trim($end)) && (count($ends) === 1 || !str_contains($end, '/'))) === $ends;
			$name = $names && str_contains($entry, '.') && !str_contains($entry, '/') && !str_contains($entry, ':') && !validate_ipv4($entry);
			$active = $name || $address && !($names && (str_contains($entry, '/') || str_contains($entry, ':')));
			$lines[] = $active ? $kept : "# {$kept}";
			$looked_up = $looked_up || $name;
			$off = $off || !$active;
		}
	}
	$left = implode("\n", $lines);
	return [array_values($asns), trim($left) === '' ? '' : $left, $looked_up, $off];
}

/** The feeds and groups of one type while pfb_feeds_convert() makes them. */
final class PfbFeedsConversion
{
	/** @var list<array<string, mixed>> the stored feeds made so far */
	public array $feeds = [];
	/** @var list<array{0: string, 1: string}> the names of today, each with the ID that its files and its history go to */
	public array $ids = [];
	/** @var array<string, list<string>> what the user should know, by the key of its text in pfb_feeds_convert_notices() */
	public array $notes = [];

	/** @var list<array<string, mixed>> by the index in $feeds: `source` and `settings`, which two rows of one feed share; `hold` and `never`, NULL while no row says; `rank` of its frequency */
	private array $facts = [];
	/** @var array<string, array<string, mixed>> */
	private array $catalog;
	/** @var array<string, bool> the names that a new one must not take */
	private array $names = [];

	/** @param list<array<string, mixed>> $stored the type's feeds that are already there, whose IDs are used again */
	public function __construct(private readonly string $gtype, private array $stored)
	{
		$this->catalog = pfb_catalog_feeds($gtype);
	}

	/**
	 * @param array<mixed> $groups the type's groups of an earlier version
	 * @return list<array<string, mixed>> the stored groups
	 */
	public function groups(array $groups): array
	{
		$groups = array_values(array_map('pfb_feed_group_scripts', array_filter($groups, static fn(mixed $g): bool => is_array($g) && $g !== [])));
		foreach ($groups as $group) {
			foreach (self::rows($group) as $row) {
				$this->names[self::word($row['header'] ?? '')] = TRUE;
			}
		}
		$made = $seen = [];
		foreach ($groups as $group) {
			$items = [];
			$runs = pfb_group_action_valid($group['action'] ?? NULL, $this->gtype) && $group['action'] !== 'Disabled';
			$native = pfb_core_feed_rows_native($group, $this->gtype);
			foreach (self::rows($group) as $r => $row) {
				$name = self::word($row['header'] ?? '');
				if ($name === '' && trim((string) ($row['url'] ?? '')) === '') {
					continue;
				}
				$format = strtolower(is_string($row['format'] ?? NULL) ? $row['format'] : '');
				$row['format'] = in_array($format, pfb_core_feed_formats($this->gtype), TRUE) ? $format : 'auto';
				// Core takes the first feed of a name. A second one has not run, and does not start to.
				$second = $name !== '' && isset($seen[$name]);
				$row['header'] = $second ? $this->freeName($name) : $name;
				if ($second) {
					$row['state'] = 'Disabled';
					$this->notes['renamed'][] = $row['header'];
				} elseif (isset($native[$r])) {
					$seen[$name] = TRUE;
				}
				match ($row['format']) {
					'geoip'         => $this->dataEntry($items, 'country', $row, ['code' => strtok($row['url'], ' ') ?: '']),
					'asn', 'whois'  => $this->typedRow($items, $group, $row, $runs, !$second),
					default         => $this->feedRow($items, $group, $row, $runs, !$second),
				};
			}
			$this->customList($items, $group, $runs);
			$made[] = array_diff_key($group, array_flip(PFB_FEEDS_FORMER_GROUP_CELLS)) + ['item' => $items];
		}
		foreach ($this->stored as $feed) {	// a feed that no converted row is
			$feed['name'] = isset(array_column($this->feeds, NULL, 'name')[$feed['name']]) ? $this->freeName($feed['name']) : $feed['name'];
			$this->feeds[] = $feed;
		}
		return $made;
	}

	/** @return array<int, array<string, mixed>> */
	private static function rows(array $group): array
	{
		return array_filter(is_array($group['row'] ?? NULL) ? $group['row'] : [], 'is_array');
	}

	/** A stored name as Core reads it. */
	private static function word(mixed $name): string
	{
		return is_scalar($name) ? pfb_normalize_row_header((string) $name)['header'] : '';
	}

	/** $name if nothing has it, else with the first number that makes it free. */
	private function freeName(string $name): string
	{
		$free = $name;
		for ($n = 2; isset($this->names[$free]); $n++) {
			$free = "{$name}_{$n}";
		}
		$this->names[$free] = TRUE;
		return $free;
	}

	/** Add a country or an AS number, $cells, with the name, state and scripts of $row. A group has each once: of two, the first that is on. */
	private function dataEntry(array &$items, string $kind, array $row, array $cells): void
	{
		$entry = ['kind' => $kind, 'state' => ($row['state'] ?? '') === 'Disabled' ? 'Disabled' : 'Enabled'] + $cells + ['name' => $row['header']]
			+ array_filter(array_intersect_key($row, array_flip(PFB_FEED_SCRIPT_CELLS)), static fn(mixed $v): bool => $v !== '');
		$at = array_key_first(array_filter($items, static fn(array $i): bool => array_intersect_assoc($cells, $i) === $cells));
		if ($at === NULL) {
			$items[] = $entry;
			return;
		}
		[$stays, $goes] = $items[$at]['state'] === 'Disabled' && $entry['state'] === 'Enabled' ? [$entry, $items[$at]] : [$items[$at], $entry];
		$items[$at] = $stays;
		if ($goes['name'] !== $stays['name']) {
			$this->notes['merged'][] = "{$goes['name']} → {$stays['name']}";
		}
	}

	/** The name of an AS number that had none of its own. */
	private function asnName(string $asn): string
	{
		return isset($this->names[$asn]) ? $this->freeName($asn) : $asn;
	}

	private static function schedule(array $group): array
	{
		return ['cron' => in_array($group['cron'] ?? NULL, PFB_CORE_FEED_CRON, TRUE) ? $group['cron'] : 'Never'] + array_intersect_key($group, array_flip(PFB_FEED_SCHEDULE_CELLS));
	}

	/** Take the ID of a feed that is already there: the one that $is finds first. */
	private function storedId(callable ...$is): ?string
	{
		foreach ($is as $matches) {
			foreach ($this->stored as $n => $feed) {
				if ($matches($feed)) {
					unset($this->stored[$n]);
					return $feed['id'];
				}
			}
		}
		return NULL;
	}

	/** A row that is downloaded: a reference to its feed, which is one of the feeds made so far when nothing that the feed owns differs. */
	private function feedRow(array &$items, array $group, array $row, bool $runs, bool $known): void
	{
		$row = pfb_catalog_row_now($this->catalogRow($row), $this->catalog);
		$row['url'] = pfb_feed_url_unescape((string) ($row['url'] ?? ''), $row['format']);
		$facts = self::facts($row, (string) ($group['srcint'] ?? ''));
		$on = ($row['state'] ?? '') !== 'Disabled';
		$hold = !$on ? NULL : (in_array($row['state'] ?? '', ['Hold', 'Flex'], TRUE) ? $row['state'] : 'Enabled');
		$rank = (array_search($group['cron'] ?? NULL, PFB_CORE_FEED_CRON, TRUE) ?: count(PFB_CORE_FEED_CRON));
		$never = $on && $runs ? $rank === count(PFB_CORE_FEED_CRON) : NULL;
		$item = ['kind' => 'feed', 'state' => $on ? 'Enabled' : 'Disabled'] + ($this->gtype === 'dnsbl' ? ['action' => ($row['action'] ?? '') === 'Permit' ? 'Permit' : 'Deny'] : []);

		$other = NULL;
		foreach ($facts['source'][0] === '' ? [] : $this->facts as $n => $has) {
			if ($has['source'] !== $facts['source']) {
				continue;
			}
			$other ??= $this->feeds[$n]['name'];
			$id = $this->feeds[$n]['id'];
			$at = array_key_first(array_filter($items, static fn(array $i): bool => ($i['feed'] ?? NULL) === $id));
			if ($has['settings'] !== $facts['settings'] || $hold !== NULL && $has['hold'] !== NULL && $hold !== $has['hold']
			    || $never !== NULL && $has['never'] !== NULL && $never !== $has['never']
			    || $at !== NULL && ($items[$at]['action'] ?? '') !== ($item['action'] ?? '')) {
				continue;
			}
			if ($at === NULL) {
				$items[] = $item + ['feed' => $id];
			} elseif ($on) {
				$items[$at]['state'] = 'Enabled';
			}
			if ($has['hold'] === NULL && $hold !== NULL) {
				$this->facts[$n]['hold'] = $this->feeds[$n]['state'] = $hold;
			}
			if ($never !== NULL && ($has['never'] === NULL || $rank < $has['rank'])) {
				$this->feeds[$n] = self::schedule($group) + array_diff_key($this->feeds[$n], array_flip(PFB_FEED_SCHEDULE_CELLS));
				[$this->facts[$n]['never'], $this->facts[$n]['rank']] = [$never, $rank];
			}
			$this->remember($known, $row['header'], $id);
			$this->notes['merged'][] = "{$row['header']} → {$this->feeds[$n]['name']}";
			return;
		}

		$catalog = $this->catalog[$row['catalog_feed'] ?? ''] ?? NULL;
		$taken = array_column($this->feeds, 'id');
		$of_catalog = $catalog !== NULL && !in_array($catalog['id'], $taken, TRUE) && pfb_feed_is_catalogs($row, $catalog);
		$own = fn(array $feed): bool => !isset($feed['text']) && !isset($this->catalog[$feed['id']]);
		$id = $of_catalog ? $catalog['id'] : $this->storedId(
			static fn(array $feed): bool => $own($feed) && $feed['name'] === $row['header'],
			static fn(array $feed): bool => $own($feed) && ['source' => $facts['source'], 'settings' => $facts['settings']] === self::facts($feed, $feed['srcint'] ?? '')) ?? pfb_feed_id_new();
		if ($of_catalog) {
			$this->storedId(static fn(array $feed): bool => $feed['id'] === $id);
		}
		$cells = array_intersect_key($row, array_flip(['url', 'format', ...array_diff(PFB_FEED_CREDENTIAL_CELLS, ['auth', 'bearer']), ...PFB_FEED_SCRIPT_CELLS])) + ['srcint' => $group['srcint'] ?? ''];
		$this->feeds[] = ['id' => $id] + ($catalog !== NULL && !$of_catalog ? ['catalog_feed' => $catalog['id']] : []) + ['name' => $row['header']]
			+ array_filter($cells, static fn(mixed $v): bool => $v !== '' && $v !== NULL) + ['url' => '', 'state' => $hold ?? 'Enabled'] + self::schedule($group);
		$this->facts[array_key_last($this->feeds)] = $facts + ['hold' => $hold, 'never' => $never, 'rank' => $rank];
		$items[] = $item + ['feed' => $id];
		$this->remember($known, $row['header'], $id);
		if ($other !== NULL) {
			$this->notes['variants'][] = "{$other} and {$row['header']}";
		}
	}

	/** $row with the ID that its catalog feed has now, if it is one. */
	private function catalogRow(array $row): array
	{
		$feed = pfb_feed_catalog_match($row, $this->catalog);
		return ($feed === NULL ? [] : ['catalog_feed' => $feed['id']]) + array_diff_key($row, $feed === NULL ? ['catalog_feed' => ''] : []);
	}

	/** @return array{source: list<mixed>, settings: list<string>} what two rows of one feed have in common */
	private static function facts(array $row, string $srcint): array
	{
		$cells = pfb_feed_source_cells($row);
		unset($cells['url']);
		ksort($cells);
		return ['source' => [...pfb_core_feed_url_read($row['url'] ?? '', $row['format']), $cells],
			'settings' => [$row['format'], $row['script_pre'] ?? '', $row['script_post'] ?? '', $srcint]];
	}

	private function remember(bool $known, string $name, string $id): void
	{
		if ($known && $name !== '') {
			$this->ids[] = [$name, $id];
		}
	}

	/** A row with the format Whois or ASN: Core reads both alike, a name by its dot and an AS number without one. */
	private function typedRow(array &$items, array $group, array $row, bool $runs, bool $known): void
	{
		$on = $runs && ($row['state'] ?? '') !== 'Disabled';
		$never = ($row['state'] ?? '') === 'Hold' || self::schedule($group)['cron'] === 'Never';
		$text = $row['format'] === 'asn' ? (strtok(html_entity_decode((string) $row['url']), ' ') ?: '') : (string) $row['url'];
		[$asns, $text, $looked_up] = pfb_custom_text_split($text, $this->gtype, TRUE);
		if ($row['format'] === 'asn' && $asns === [] && !$looked_up) {
			$asns = [$text];	// what is wrong with it is for the page to say
		}
		foreach ($asns as $n => $asn) {
			$this->dataEntry($items, 'asn', ($n === 0 ? [] : ['header' => $this->asnName($asn)]) + $row, ['asn' => $asn]);
		}
		if ($asns !== [] && $on && $never) {
			$this->notes['followed'][] = $row['header'];
		}
		if ($looked_up || $asns === []) {
			$name = $asns === [] ? $row['header'] : $this->freeName("{$row['header']}_custom");
			$id = $this->source($name, $text, $row, $this->lookups($group, $name, $never, $on));
			$items[] = ['kind' => 'feed', 'state' => ($row['state'] ?? '') === 'Disabled' ? 'Disabled' : 'Enabled', 'feed' => $id];
			$this->remember($known, $row['header'], $id);
		}
	}

	/** The group's Custom List: its AS numbers, then the Custom Source with the rest. */
	private function customList(array &$items, array $group, bool $runs): void
	{
		$text = mb_scrub((string) base64_decode(is_string($group['custom'] ?? NULL) ? $group['custom'] : ''), 'UTF-8');
		if (trim($text) === '') {
			return;
		}
		$names = ($group['whois_convert'] ?? '') === 'on';
		[$asns, $text, $looked_up, $off] = pfb_custom_text_split($text, $this->gtype, $names);
		$listed = self::word($group['aliasname'] ?? '') . '_custom';
		$never = self::schedule($group)['cron'] === 'Never';
		foreach ($asns as $asn) {
			if (!in_array($asn, array_column(array_filter($items, static fn(array $i): bool => $i['state'] === 'Enabled'), 'asn'), TRUE)) {
				$this->dataEntry($items, 'asn', ['header' => $this->asnName($asn)], ['asn' => $asn]);
			}
		}
		if ($asns !== [] && $runs && $never) {
			$this->notes['followed'][] = $listed;
		}
		if ($text === '') {
			return;
		}
		$name = $this->freeName($listed);
		$id = $this->source($name, $text, [], $looked_up ? $this->lookups($group, $name, $never, $runs) : []);
		$items[] = ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id] + ($this->gtype === 'dnsbl' ? ['action' => 'Deny'] : []);
		$this->remember($name === $listed, $name, $id);
		if ($off) {
			$this->notes['commented'][] = $name;
		}
	}

	/** When the names of a Custom Source are looked up: as its group was, and weekly instead of never. */
	private function lookups(array $group, string $name, bool $never, bool $on): array
	{
		if ($never && $on) {
			$this->notes['weekly'][] = $name;
		}
		return ($never ? ['cron' => 'Weekly'] : []) + self::schedule($group);
	}

	/** Make the Custom Source $name. */
	private function source(string $name, string $text, array $scripts, array $schedule): string
	{
		$id = $this->storedId(static fn(array $feed): bool => isset($feed['text']) && $feed['name'] === $name) ?? pfb_feed_id_new();
		$this->feeds[] = ['id' => $id, 'name' => $name, 'text' => base64_encode($text)]
			+ array_filter(array_intersect_key($scripts, array_flip(PFB_FEED_SCRIPT_CELLS)), static fn(mixed $v): bool => $v !== '') + ['state' => 'Enabled'] + $schedule;
		return $id;
	}
}

/** Whether a stored group has the categories of the provider $id (of any, without one) and nothing else. */
function pfb_group_has_categories_only(array $group, ?string $id = NULL): bool {
	$items = $group['item'] ?? [];
	return $items !== [] && array_filter($items, static fn(array $i): bool => $i['kind'] !== 'category' || $id !== NULL && $i['provider'] !== $id) === [];
}

/** $groups with $new before the first of them that is not Primary, which is where DNSBL Category's lists were. */
function pfb_groups_with_categories(array $groups, array $new): array {
	$at = array_key_first(array_filter($groups, static fn(array $g): bool => ($g['order'] ?? '') !== 'primary')) ?? count($groups);
	array_splice($groups, $at, 0, $new);
	return $groups;
}

/**
 * The categories of DNSBL Category, a selection and one logging setting for each provider, as DNSBL groups (issue #6102): a group with the
 * provider's title, or `<title>_Category` when the user has a group of that name.
 *
 * @param list<array<string, mixed>> $groups the stored DNSBL groups
 * @return array{0: list<array<string, mixed>>, 1: array<string, mixed>, 2: array<string, string>} the groups, the section without what they
 *   took, and the names that a policy has to add: the user's group => the categories' group
 */
function pfb_categories_convert(array $blacklist, array $groups): array {
	$on = !in_array($blacklist['blacklist_enable'] ?? '', ['', 'Disable'], TRUE) ? pfb_csv_list($blacklist['blacklist_selected'] ?? NULL) : [];
	$logging = pfb_dnsbl_blacklist_logging($blacklist);
	$new = $policies = [];
	foreach ($blacklist['item'] as $n => $item) {
		if (!is_array($item) || !isset($item['selected'])) {
			continue;
		}
		unset($blacklist['item'][$n]['selected']);
		$title = preg_replace('/\W/', '', is_string($item['title'] ?? NULL) ? $item['title'] : '');
		$categories = pfb_csv_list($item['selected']);
		if ($title === '' || $title === 'Shallalist' || $categories === []) {
			continue;
		}
		$group = ['aliasname' => $title, 'description' => '', 'action' => in_array($item['xml'], $on, TRUE) ? 'unbound' : 'Disabled', 'sort' => 'no-sort',
			'logging' => $logging, 'order' => 'default', 'filter_top1m' => '', 'item' => array_map(static fn(string $category): array
				=> ['kind' => 'category', 'state' => 'Enabled', 'provider' => $item['xml'], 'category' => $category, 'action' => 'Deny'], $categories)];
		$names = array_column($groups, 'aliasname');
		$own = array_key_first(array_filter($groups, static fn(array $g): bool => in_array($g['aliasname'] ?? '', [$title, "{$title}_Category"], TRUE)
			&& pfb_group_has_categories_only($g, $item['xml'])));
		for ($i = 1; $own === NULL && in_array($group['aliasname'], $names, TRUE); $i++) {
			$group['aliasname'] = "{$title}_Category" . ($i === 1 ? '' : $i);
		}
		if ($own === NULL) {
			$new[] = $group;
		} else {
			$group['aliasname'] = $groups[$own]['aliasname'];
			$groups[$own] = $group;
		}
		if ($group['aliasname'] !== $title) {
			$policies[$title] = $group['aliasname'];
		}
	}
	unset($blacklist['blacklist_logging']);
	return [pfb_groups_with_categories($groups, $new), $blacklist, $policies];
}

/**
 * The groups of an earlier version, whose rows are their feeds, as feeds that exist once and groups that refer to them (issue #6119). It
 * runs whenever a section of an earlier version is there: at the upgrade, after a restored backup and after a sync from such a version. The
 * groups of that type are then replaced. A feed that is there already keeps its ID, by its name or else by its source.
 *
 * @param array<string, mixed> $sections config paths with what is stored there: the sections of PFB_FEEDS_FORMER_SECTIONS, PFB_FEEDS_SECTIONS
 *   and PFB_GROUPS_SECTIONS, each `installedpackages/<section>/config`, and `installedpackages/pfblockerngblacklist`
 * @return ?array{sections: array<string, mixed>, ids: array<string, list<array{0: string, 1: string}>>, policies: array<string, string>, notes: array<string, list<string>>}
 *   NULL without such a section; else the sections that change, NULL for one to remove; by type, each name with the ID that has its files
 *   from now on; pfb_categories_convert()'s names for the policies; and what pfb_feeds_convert_notices() has to say
 */
function pfb_feeds_convert(array $sections): ?array {
	$path = static fn(string $section): string => "installedpackages/{$section}/config";
	$list = static fn(string $section): array => is_array($sections[$path($section)] ?? NULL) ? $sections[$path($section)] : [];
	$blacklist = $sections['installedpackages/pfblockerngblacklist'] ?? NULL;
	$selected = is_array($blacklist) && is_array($blacklist['item'] ?? NULL) && array_column($blacklist['item'], 'selected') !== [];
	$changed = $ids = $policies = $notes = [];
	foreach (PFB_FEEDS_FORMER_SECTIONS as $gtype => $former) {
		if (($sections[$path($former)] ?? NULL) === NULL) {
			continue;
		}
		$conversion = new PfbFeedsConversion($gtype, $list(PFB_FEEDS_SECTIONS[$gtype]));
		$groups = $conversion->groups($list($former));
		if ($gtype === 'dnsbl') {
			$names = array_column($groups, 'aliasname');
			$groups = pfb_groups_with_categories($groups, array_values(array_filter($list(PFB_GROUPS_SECTIONS['dnsbl']),
				static fn(array $g): bool => pfb_group_has_categories_only($g) && !in_array($g['aliasname'], $names, TRUE))));
		}
		$changed = [$path($former) => NULL, $path(PFB_FEEDS_SECTIONS[$gtype]) => $conversion->feeds, $path(PFB_GROUPS_SECTIONS[$gtype]) => $groups] + $changed;
		if ($conversion->ids !== []) {
			$ids[$gtype] = $conversion->ids;
		}
		foreach ($conversion->notes as $what => $names) {
			$notes[$what] = [...$notes[$what] ?? [], ...$names];
		}
	}
	if ($selected) {
		$groups = $path(PFB_GROUPS_SECTIONS['dnsbl']);
		[$changed[$groups], $changed['installedpackages/pfblockerngblacklist'], $policies] = pfb_categories_convert($blacklist, $changed[$groups] ?? $list(PFB_GROUPS_SECTIONS['dnsbl']));
	}
	return $changed === [] ? NULL : ['sections' => $changed, 'ids' => $ids, 'policies' => $policies, 'notes' => $notes];
}

/** @return list<string> what pfb_feeds_convert() changed that the user should know, one text for each kind */
function pfb_feeds_convert_notices(array $notes): array {
	$texts = [
		'merged'    => 'These had the same source as another one, and are now that one, with its name: %s.',
		'variants'  => 'These feeds have the same source but different settings, so both were kept: %s. Remove one if you do not need both.',
		'renamed'   => 'These feeds had a name that another feed has, so they were not used. They have a new name and are off: %s.',
		'weekly'    => 'The domain names of these Custom Sources were never looked up again. They are now looked up weekly: %s.',
		'followed'  => 'The AS numbers of these lists were never updated. They now follow the ASN data: %s.',
		'commented' => 'These Custom Lists have lines that did nothing, such as addresses of the other IP version. The lines are now comments: %s.',
	];
	return array_values(array_map(static fn(string $what, array $names): string => sprintf($texts[$what], implode(', ', $names)), array_keys($notes), $notes));
}
