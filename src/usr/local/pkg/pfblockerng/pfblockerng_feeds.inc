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
	$found = $url === '' ? [] : (array_filter($feeds, static fn(array $feed): bool => $feed['url'] === $url)
		?: array_filter($feeds, static fn(array $feed): bool => pfb_feed_at_address($url, $feed)));
	$named = $found === [] ? $by_former_id($name)
		: array_filter($found, static fn(array $feed): bool => in_array($name, [$feed['legacy_id'] ?? '', strtolower($feed['header'])], TRUE));
	return reset($named) ?: reset($found) ?: NULL;
}

/** Whether $url is an address of the catalog's $feed, of today or a former one; http for https, a key and a login do not count. */
function pfb_feed_at_address(string $url, array $feed): bool {
	$bare = static fn(string $url): string => preg_replace('~^https?://~', '', $url);
	return array_filter([$feed['url'], ...$feed['past_urls'] ?? []], static fn(string $known): bool => $bare(pfb_catalog_feed_url($url, $known)) === $bare($known)) !== [];
}

/** Whether a stored $row downloads and reads exactly what the catalog's $feed says: a key filled in to its address changes nothing. */
function pfb_feed_is_catalogs(array $row, array $feed): bool {
	$cells = pfb_feed_source_cells($row);
	if (str_contains($feed['url'], '_API_KEY_')) {
		$cells['url'] = pfb_catalog_feed_url($cells['url'] ?? '', $feed['url']);
	}
	return $row['format'] === 'auto' && ($row['script_pre'] ?? '') === ($feed['script'] ?? '') && $cells == pfb_feed_source_cells(pfb_catalog_feed_row($feed));
}

/** Whether Core reads a typed DNSBL text as Adblock rules, as DNSBLFeedIsABP() says: its first line that is not empty is an Adblock header. */
function pfb_custom_text_is_adblock(string $text): bool {
	$line = explode("\n", ltrim($text, "\r\n"), 2)[0];
	return preg_match('/^\[\s*(?:adblock|ublock|adguard)[^\]]*\]$/iD', trim(str_replace(["\u{FEFF}", "\r"], '', $line), " \t\n\0\x0B")) === 1;
}

/**
 * Which names take a dot for Wildcard Blocking of the stored DNSBL settings $dnsbl, maybe of an earlier version: those it blocks with all
 * their subdomains (a zone of Core's tldWildcardClassify(): a public suffix and one label more), and the public suffixes, which Core blocks
 * alone, dot or not. A dot on any other name would block more than the option did. NULL while the option is off.
 *
 * @return ?\Closure(string): bool
 */
function pfb_wildcard_blocked(array $dnsbl): ?\Closure {
	$cell = static fn(string $key, string $former): string => is_string($value = $dnsbl[$key] ?? $dnsbl[$former] ?? '') ? $value : '';
	if ($cell('tld_wildcard', 'pfb_tld') === '') {
		return NULL;
	}
	$names = static fn(string $text): array => array_map(static fn(string $line): string => trim(trim($line), '.'), pfb_text_area_decode($text, TRUE, FALSE, TRUE));
	$excluded = array_flip($names($cell('tld_wildcard_exclusion', 'tldexclusion')));
	$kept = $excluded + array_flip($names($cell('tld_wildcard_blacklist', 'tldblacklist')));
	$private = pfb_cfg_toggle_read($dnsbl['pfb_psl_include_private'] ?? 'on') === PfbToggle::On;
	return static function (string $name) use ($excluded, $kept, $private): bool {
		$name = pfb_psl_rule_name($name) ?? '';
		$suffix = substr((string) strstr($name, '.'), 1);
		if ($suffix === '' || isset($excluded[$name]) || isset($kept[$suffix]) || isset($kept[substr((string) strrchr($name, '.'), 1)])) {
			return FALSE;
		}
		return isset(pfb_psl_suffix_rules(NULL, $private)["!{$name}"]) || pfb_psl_is_public_suffix($name, NULL, $private) === TRUE
			|| pfb_alerts_exact_is_suffix($suffix, NULL, $private) === TRUE;
	};
}

/**
 * The DNSBL Custom List $text of an earlier version, where a dot before a domain said nothing and Wildcard Blocking added subdomains, as a
 * Custom Source, where the dot alone adds them (issue #6119): with a dot where $wildcard says so, and without one elsewhere. A top-level
 * domain alone did nothing, and becomes a comment. Any other line stays: without its dot, `.192.0.2.1` would do what it did not do.
 *
 * @param ?callable(string): bool $wildcard pfb_wildcard_blocked()
 * @return array{0: string, 1: bool} the text, and whether a line became a comment
 */
function pfb_custom_domains_convert(string $text, ?callable $wildcard): array {
	if (pfb_custom_text_is_adblock($text)) {
		return [$text, FALSE];
	}
	$label = '[^\s\x00-\x2c.\/\x3a-\x40\x5b-\x5e\x60\x7b-\x7f]+';
	$off = FALSE;
	$converted = preg_replace_callback("/^((?:[^\\S\\n]|\\x{FEFF})*)(\\.?)((?:{$label}\\.)*(?!\\d+\\.?(?:\\s|$)){$label})(\\.?(?:[^\\S\\n]+(?:#.*)?)?)$/mu",
		static function (array $m) use (&$off, $wildcard): string {
			[$line, $start, $dot, $name, $rest] = $m;
			$name = str_replace(['。', '．', '｡'], '.', $name);	// a dot of a name that is not ASCII
			if (!str_contains($name, '.')) {
				$off = $off || $dot !== '';
				return $dot === '' ? $line : "# {$line}";
			}
			return $start . ($wildcard !== NULL && $wildcard($name) ? '.' : '') . $name . $rest;
		}, $text);
	return [$converted ?? $text, $off];
}

/**
 * What a typed text of an earlier version (a Custom List, a Whois or an ASN source) becomes (issue #6130). A line that does nothing there is
 * kept as a comment, so that the conversion blocks nothing new: with $names (Enable Domain/AS) every address, which was looked up as a
 * name, else every line but the family's addresses, networks and ranges. For the lines of a DNSBL group, see pfb_custom_domains_convert().
 *
 * @param ?callable(string): bool $wildcard pfb_wildcard_blocked(), for a DNSBL group
 * @return array{0: list<string>, 1: string, 2: bool, 3: bool} its AS numbers (`AS<number>`), each once; the text without them; whether it
 *   has a domain name to look up; whether a line became a comment
 */
function pfb_custom_text_split(string $text, string $gtype, bool $names, ?callable $wildcard = NULL): array {
	if ($gtype === 'dnsbl') {
		[$text, $off] = pfb_custom_domains_convert($text, $wildcard);
		return [[], $text, FALSE, $off];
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
			$ends = explode('-', $entry, 2);
			$address = array_filter($ends, static fn(string $end): bool => $own(trim($end)) && (count($ends) === 1 || !str_contains($end, '/'))) === $ends;
			$name = $names && str_contains($entry, '.') && !str_contains($entry, '/') && !str_contains($entry, ':') && !validate_ipv4($entry);
			$active = $names ? $name : $address;
			$lines[] = $active ? $kept : "# {$kept}";
			$looked_up = $looked_up || $name;
			$off = $off || !$active;
		}
	}
	$left = implode("\n", $lines);
	return [array_values($asns), trim($left) === '' ? '' : $left, $looked_up, $off];
}

/** The settings of a feed that make its download over HTTPS less safe (issue #6582): the stored cell, `on` or none, by Core's field. */
const PFB_FEED_TLS_CELLS = ['skipCertificateCheck' => 'skip_cert', 'allowOldTls' => 'old_tls'];

/** Which of PFB_FEED_TLS_CELLS hold for the stored feed $feed: none beside a credential set, with which Core refuses both. @return list<string> */
function pfb_feed_tls_cells(array $feed): array {
	return in_array($feed['credential'] ?? '', ['', []], TRUE) ? array_values(array_filter(PFB_FEED_TLS_CELLS, static fn(string $cell): bool => ($feed[$cell] ?? '') === 'on')) : [];
}

/**
 * The stored feeds $feeds without the Download Mode Flex of an earlier version (issue #6582): it becomes Enabled with both of PFB_FEED_TLS_CELLS. A
 * feed with a credential set loses them, or keeps none: Flex did nothing for it.
 *
 * @param list<string> $names gets the name of each feed that got the two
 */
function pfb_feeds_without_flex(array $feeds, array &$names = []): array {
	foreach ($feeds as $n => $feed) {
		if (!is_array($feed)) {
			continue;
		}
		$flex = ($feed['state'] ?? NULL) === 'Flex';
		$feed = $flex ? ['state' => 'Enabled'] + array_fill_keys(PFB_FEED_TLS_CELLS, 'on') + $feed : $feed;
		$on = pfb_feed_tls_cells($feed);
		$feeds[$n] = array_diff_key($feed, array_flip(array_diff(PFB_FEED_TLS_CELLS, $on)));
		if ($flex && $on !== []) {
			$names[] = is_string($feed['name'] ?? NULL) ? $feed['name'] : '';
		}
	}
	return $feeds;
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

	/**
	 * @param list<array<string, mixed>> $stored the type's feeds that are already there, whose IDs are used again
	 * @param ?\Closure(string): bool $wildcard pfb_wildcard_blocked()
	 */
	public function __construct(private readonly string $gtype, private array $stored, private readonly ?\Closure $wildcard, private readonly array $pairs = [])
	{
		$this->stored = array_values(array_filter($stored, static fn(mixed $f): bool => is_array($f) && is_string($f['id'] ?? NULL) && is_string($f['name'] ?? NULL)));
		$this->catalog = pfb_catalog_feeds($gtype, TRUE);	// Core may be waiting for this conversion: it reads its settings through it
	}

	/**
	 * @param array<mixed> $groups the type's groups of an earlier version
	 * @return list<array<string, mixed>> the stored groups
	 */
	public function groups(array $groups): array
	{
		$groups = array_values(array_map('pfb_feed_group_scripts', array_filter($groups, static fn(mixed $g): bool => is_array($g) && $g !== [])));
		// Core takes the first feed of a name that it can use. Any other one has not run, and does not start to.
		$has = $usable = $made = [];
		foreach ($groups as $n => $group) {
			foreach (self::rows($group) as $r => $row) {
				$name = self::word($row['header'] ?? '');
				$this->names[$name] = TRUE;
				$ran = $this->ran($row);
				if (!isset($has[$name]) || $ran && !isset($usable[$name])) {
					$has[$name] = [$n, $r];
				}
				$usable += $ran ? [$name => TRUE] : [];
			}
		}
		foreach ($this->groupNames($groups) as $n => [$name, $ran]) {
			$group = ['aliasname' => $name] + ($ran ? [] : ['action' => 'Disabled']) + $groups[$n];
			if (!$ran) {
				$this->notes['groups'][] = $name;
			}
			$items = [];
			$runs = pfb_group_action_valid($group['action'] ?? NULL, $this->gtype) && $group['action'] !== 'Disabled';
			foreach (self::rows($group) as $r => $row) {
				$name = self::word($row['header'] ?? '');
				$row['url'] = is_scalar($row['url'] ?? NULL) ? (string) $row['url'] : '';
				if ($name === '' && trim($row['url']) === '') {
					continue;
				}
				$format = strtolower(is_string($row['format'] ?? NULL) ? $row['format'] : '');
				$row['format'] = in_array($format, pfb_core_feed_formats($this->gtype), TRUE) ? $format : 'auto';
				$second = $name === '' || $has[$name] !== [$n, $r] || pfb_header_reserved_error($name) !== '';	// and a name that Core takes from no feed
				if ($second) {
					$row['header'] = $this->freeName($name === '' ? 'Feed' : $name);
					$row['state'] = 'Disabled';
					$this->notes['renamed'][] = $row['header'];
				} elseif (strlen($name) > PFB_SHARED_NAME_MAX) {
					$row['header'] = $this->freeName($name);
				} else {
					$row['header'] = $name;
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
			$feed['name'] = (strlen($feed['name']) > PFB_SHARED_NAME_MAX || isset(array_column($this->feeds, NULL, 'name')[$feed['name']]))
				? $this->freeName($feed['name'])
				: $feed['name'];
			$this->feeds[] = $feed;
		}
		return $made;
	}

	/** Whether Core used a stored row: it left out one that broke a rule of its settings, which it would have refused whole. */
	private function ran(array $row): bool
	{
		$cell = static fn(string $key): string => is_scalar($row[$key] ?? NULL) ? (string) $row[$key] : '';
		$format = strtolower($cell('format'));
		$format = in_array($format, pfb_core_feed_formats($this->gtype), TRUE) ? $format : 'auto';
		[$url, $credentials] = pfb_core_feed_url_read($cell('url'), $format);
		$text = static fn(mixed $header, string $key): string => is_array($header) && is_string($header[$key] ?? NULL) ? $header[$key] : '';
		$headers = array_map(static fn(mixed $h): array => ['name' => $text($h, 'name'), 'value' => $text($h, 'value')],
			array_values(is_array($row['headers']['item'] ?? NULL) ? $row['headers']['item'] : []));
		return $cell('header') !== '' && pfb_header_reserved_error($cell('header')) === '' && preg_match('/[\p{C}<>"]/u', $url . $credentials) === 0
			&& preg_match('/^[A-Za-z0-9_-]{0,64}$/D', $cell('credential')) === 1
			&& pfb_core_feed_credential_fault(['url' => $url, 'credentials' => $credentials, 'credential' => $cell('credential'), 'basicUser' => $cell('basic_user'),
				'basicPassword' => $cell('basic_password'), 'headers' => $headers, 'format' => $format]) === NULL
			&& ($cell('state') === 'Disabled' || $url !== '' && !str_contains($url, '_API_KEY_'))
			&& pfb_core_feed_url_read(pfb_core_feed_url_stored($url, $credentials, $format), $format) === [$url, $credentials];
	}

	/**
	 * The name of each group and whether Core used the group: of those with one name, the first that is stored as Core reads it. Any other one
	 * gets a name that is free.
	 *
	 * @return array<int, array{0: string, 1: bool}>
	 */
	private function groupNames(array $groups): array
	{
		$most = $this->gtype === 'dnsbl' ? PFB_SHARED_NAME_MAX : 24;
		$names = array_map(static fn(array $g): string => self::word($g['aliasname'] ?? ''), $groups);
		$first = [];
		foreach ($names as $n => $name) {
			if ($name !== '' && ($this->gtype === 'dnsbl' || strlen($name) <= $most) && (!isset($first[$name]) || $groups[$first[$name]]['aliasname'] !== $name && $groups[$n]['aliasname'] === $name)) {
				$first[$name] = $n;
			}
		}
		$taken = [];
		foreach ($first as $name => $n) {
			if (strlen($name) <= $most) {
				$taken[$name] = $n;
			}
		}
		$result = [];
		foreach ($names as $n => $name) {
			$free = $name;
			$used = ($first[$name] ?? NULL) === $n;
			if (!$used || strlen($name) > $most) {
				$base = $name === '' ? 'Group' : $name;
				$free = substr($base, 0, $most);
				for ($i = 2; isset($taken[$free]); $i++) {
					$free = substr($base, 0, $most - strlen("_{$i}")) . "_{$i}";
				}
				$taken[$free] = $n;
			}
			$result[$n] = [$free, $used];
		}
		return $result;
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
		$base = substr($name, 0, PFB_SHARED_NAME_MAX);
		$free = $base;
		for ($n = 2; isset($this->names[$free]); $n++) {
			$suffix = "_{$n}";
			$free = substr($base, 0, PFB_SHARED_NAME_MAX - strlen($suffix)) . $suffix;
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

	/** The ID that a former feed or Custom List called $name got before, whose files are there, or else a new one. */
	private function newId(string $name): string
	{
		$id = NULL;
		foreach ($this->pairs as [$from, $to]) {
			$id = in_array($from, [$name, $id], TRUE) ? $to : $id;
		}
		$taken = isset($this->catalog[$id]) || in_array($id, array_column([...$this->feeds, ...$this->stored], 'id'), TRUE);
		return $id === NULL || $taken ? pfb_feed_id_new() : $id;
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
			static fn(array $feed): bool => $own($feed) && ['source' => $facts['source'], 'settings' => $facts['settings']] === self::facts($feed, $feed['srcint'] ?? '')) ?? $this->newId($row['header']);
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
			$this->notes['variants'][] = "{$other} / {$row['header']}";
		}
	}

	/**
	 * $row with the ID that its catalog feed has now, if it is one, and with that feed's script where it has none (issue #6138). Any other
	 * DNSBL row without one gets the script of the catalog feed that has its address: Core read the columns of such a list itself.
	 */
	private function catalogRow(array $row): array
	{
		$feed = pfb_feed_catalog_match($row, $this->catalog);
		$scripted = ['script_pre' => $feed['script'] ?? ''] + $row;
		if ($feed !== NULL && ($row['script_pre'] ?? '') === '') {
			if (pfb_feed_is_catalogs($scripted, $feed)) {
				$row = $scripted;
			} elseif ($this->gtype === 'dnsbl') {
				$there = array_filter($this->catalog, static fn(array $f): bool => pfb_feed_at_address((string) ($row['url'] ?? ''), $f));
				$row = ['script_pre' => reset($there)['script'] ?? ''] + $row;
			}
		}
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
		[$asns, $text, $looked_up, $off] = pfb_custom_text_split($text, $this->gtype, $names, $this->wildcard);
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
		$id = $this->storedId(static fn(array $feed): bool => isset($feed['text']) && $feed['name'] === $name) ?? $this->newId($name);
		$this->feeds[] = ['id' => $id, 'name' => $name, 'text' => base64_encode($text)]
			+ array_filter(array_intersect_key($scripts, array_flip(PFB_FEED_SCRIPT_CELLS)), static fn(mixed $v): bool => $v !== '') + ['state' => 'Enabled'] + $schedule;
		return $id;
	}
}

/** @return list<string> the providers that DNSBL Category is on for */
function pfb_category_providers_on(array $blacklist): array {
	return in_array($blacklist['blacklist_enable'] ?? '', ['', 'Disable'], TRUE) ? [] : pfb_csv_list($blacklist['blacklist_selected'] ?? NULL);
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
	$on = pfb_category_providers_on($blacklist);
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
		if ($group['aliasname'] !== $title && $group['action'] === 'unbound') {	// a policy with a group that is off does not apply at all
			$policies[$title] = $group['aliasname'];
		}
	}
	unset($blacklist['blacklist_logging']);
	return [pfb_groups_with_categories($groups, $new), $blacklist, $policies];
}

/** The Custom Source of the addresses that the user exempts, and the Exempt group that has it (issue #6162). */
const PFB_EXEMPT_NAMES = ['ipv4' => 'User_IPv4_Whitelist', 'ipv6' => 'User_IPv6_Whitelist'];

/** The shortest and the longest prefix length of a network that an Exempt group takes: Core's ExemptBits() in go/pfb_core/settings. */
const PFB_EXEMPT_BITS = ['ipv4' => [8, 32], 'ipv6' => [32, 128]];

/**
 * The lists of an earlier version that are each a Custom Source in a group of its own (issue #6162), by the name of both: the section of settings
 * that held the list; its `keys`, the later one first; the `switch` that it needed, by its keys, and what that was without one; what the
 * group does with the source; and the source's `content` cell.
 */
const PFB_USER_LISTS = [
	PFB_EXEMPT_NAMES['ipv4'] => ['gtype' => 'ipv4', 'section' => 'ip', 'keys' => ['v4suppression'], 'switch' => ['suppression'], 'absent' => 'on', 'use' => 'Exempt'],
	PFB_EXEMPT_NAMES['ipv6'] => ['gtype' => 'ipv6', 'section' => 'ip', 'keys' => ['v6suppression'], 'switch' => ['suppression'], 'absent' => 'on', 'use' => 'Exempt'],
	'User_DNSBL_Whitelist'   => ['gtype' => 'dnsbl', 'section' => 'dnsbl', 'keys' => ['whitelist', 'suppression'], 'switch' => [], 'absent' => 'on', 'use' => 'Permit'],
	'User_TLD_Blacklist'     => ['gtype' => 'dnsbl', 'section' => 'dnsbl', 'keys' => ['tld_wildcard_blacklist', 'tldblacklist'], 'switch' => ['tld_wildcard', 'pfb_tld'], 'absent' => '',
		'use' => 'Deny', 'content' => 'tlds'],
	'User_Regex_Blacklist'   => ['gtype' => 'dnsbl', 'section' => 'dnsbl', 'keys' => ['pfb_regex_list'], 'switch' => ['pfb_regex'], 'absent' => '', 'use' => 'Deny', 'content' => 'regex'],
	'User_No_AAAA'           => ['gtype' => 'dnsbl', 'section' => 'dnsbl', 'keys' => ['pfb_noaaaa_list'], 'switch' => ['pfb_noaaaa'], 'absent' => '', 'use' => 'NoAAAA'],
];

/** The domains that the user blocks from the Alerts page: no list of an earlier version, so nothing converts it. */
const PFB_USER_BLOCKS = ['User_DNSBL_Blacklist' => ['gtype' => 'dnsbl', 'use' => 'Deny']];

/** The place among the entries of $group of the Custom Source that is the list $name of PFB_USER_LISTS or PFB_USER_BLOCKS there, each maybe with a number behind its name; NULL when the group is not that of the list. */
function pfb_user_list_entry(mixed $group, array $feeds, string $name): ?int {
	$list = (PFB_USER_LISTS + PFB_USER_BLOCKS)[$name];
	$named = static fn(mixed $of): bool => is_string($of) && preg_match("/^{$name}(_\d+)?$/D", $of) === 1;
	if (!is_array($group) || !$named($group['aliasname'] ?? NULL) || !is_array($group['item'] ?? NULL) || $list['use'] === 'Exempt' && ($group['action'] ?? NULL) !== 'Exempt') {
		return NULL;
	}
	$ids = array_column(array_filter($feeds, static fn(mixed $f): bool => is_array($f) && isset($f['text']) && $named($f['name'] ?? NULL) && ($f['content'] ?? '') === ($list['content'] ?? '')), 'id');
	return array_key_first(array_filter($group['item'], static fn(mixed $item): bool => in_array(pfb_entry_ref($item), $ids, TRUE)
		&& ($list['gtype'] !== 'dnsbl' || ($item['action'] ?? '') === $list['use'])));
}

/** What the settings $settings of an earlier version have at the first of $keys that is there, else $absent. */
function pfb_user_list_cell(array $settings, array $keys, mixed $absent): mixed {
	$at = array_key_first(array_intersect_key(array_flip($keys), $settings));
	return $at === NULL ? $absent : $settings[$at];
}

/**
 * The list $name of PFB_USER_LISTS that the settings $settings of an earlier version hold, as a Custom Source in a group of its own
 * (issue #6162). A line that did nothing there becomes a comment. A name that is taken stays with its owner, and this one gets the first
 * number that is free. One that this made before is replaced. With the list's switch off, its entry is off.
 *
 * @param list<mixed> $feeds the feeds of the type
 * @param list<mixed> $groups its groups
 * @param list<array{0: string, 1: string}> $pairs names, each with the ID that a new source of that name gets
 * @return ?array{feeds: list<mixed>, groups: list<mixed>, name: string, id: string, settings: array<string, mixed>, on: bool, commented: bool} NULL for an
 *   empty list; else also the settings without the list
 */
function pfb_user_list_convert(array $settings, string $name, array $feeds, array $groups, array $pairs): ?array {
	$list = PFB_USER_LISTS[$name];
	$stored = pfb_user_list_cell($settings, $list['keys'], '');
	[$text, $commented] = pfb_user_list_text(is_string($stored) ? $stored : '', $name);
	if (trim($text) === '') {
		return NULL;
	}
	$on = pfb_cfg_toggle_read(pfb_user_list_cell($settings, $list['switch'], $list['absent'])) === PfbToggle::On;
	return pfb_user_list_made($text, $on, $name, $feeds, $groups, $pairs) + ['settings' => pfb_user_list_taken($settings, $list), 'on' => $on, 'commented' => $commented];
}

/** $settings without $list, of PFB_USER_LISTS, and its switch, unless Wildcard Blocking is that. An empty v4suppression stays: the installer imports the alias of 2.x where it is absent. */
function pfb_user_list_taken(array $settings, array $list): array {
	return $list['gtype'] === 'dnsbl' ? array_diff_key($settings, array_flip([...$list['keys'], ...array_diff($list['switch'], ['tld_wildcard', 'pfb_tld'])]))
		: array_replace($settings, array_fill_keys($list['keys'], ''));
}

/** @return array{0: string, 1: bool} the text of the Custom Source $name for the stored list $stored, and whether a line became a comment */
function pfb_user_list_text(string $stored, string $name): array {
	$text = (string) base64_decode($stored);
	if ($name === 'User_Regex_Blacklist') {	// Core read a pattern only once
		$lines = preg_split('/\r\n?|\n/', $text);
		$seen = [];
		$used = static function (string $line) use (&$seen): bool {
			$entry = pfb_core_regex_entry($line);
			$first = $entry === NULL || !isset($seen[$entry]);
			$seen += $entry === NULL ? [] : [$entry => TRUE];
			return $first && ($entry === NULL || preg_match('/\p{C}/u', $entry) === 0);
		};
	} else {
		$lines = explode("\n", pfb_sanitize_text_area($text));
		$used = match ($name) {
			'User_DNSBL_Whitelist', 'User_No_AAAA' => pfb_whitelist_former_line(...),
			'User_TLD_Blacklist'   => pfb_tld_former_line(...),
			default                => static fn(string $line): bool => pfb_exempt_former_line($line, PFB_USER_LISTS[$name]['gtype']),
		};
	}
	$off = array_filter($lines, static fn(string $line): bool => !$used($line));
	$last = [];
	foreach ($name === 'User_No_AAAA' ? array_diff_key($lines, $off) : [] as $n => $line) {	// of two lines for one domain, only the last one counted
		$domain = trim(pfb_domain_former_entry($line), '.');
		if ($domain !== '' && isset($last[$domain])) {
			$off[$last[$domain]] = $lines[$last[$domain]];
		}
		$last[$domain] = $n;
	}
	$lines = array_replace($lines, array_map(static fn(string $line): string => "# {$line}", $off));
	if (in_array($name, ['User_DNSBL_Whitelist', 'User_No_AAAA'], TRUE)) {	// a source of domains takes a # for a comment only behind a blank, and only a space or a tab is one
		$lines = preg_replace(['/\p{Zs}/u', '/^[ \t]*([^ \t#]+)#/'], [' ', '$1 #'], $lines);
	}
	return [pfb_sanitize_text_area(implode("\n", $lines)), $off !== []];
}

/** Whether $line is one that a Suppression list used, a network with a prefix length that it took, or says nothing: a blank or a comment. */
function pfb_exempt_former_line(string $line, string $gtype): bool {
	$entry = pfb_core_table_line_entry($line);
	return $entry === NULL || preg_match('/^[^\/%]+\/([1-9]\d{0,2})$/D', $entry, $m) === 1 && (int) $m[1] >= PFB_EXEMPT_BITS[$gtype][0]
		&& ($gtype === 'ipv4' ? is_subnetv4($entry) : is_subnetv6($entry));
}

/** The entry of a line of the former DNSBL Whitelist, TLD Blacklist or No AAAA List: without its comment, in lower case and as punycode; '' for none. */
function pfb_domain_former_entry(string $line): string {
	return trim(pfb_text_area_decode(base64_encode($line), TRUE, FALSE, TRUE)[0] ?? '');
}

/** Whether $name, without a dot at an end, is one that a query can have: a last label that is a number is that of an address. */
function pfb_domain_former_name(string $name): bool {
	return $name !== '' && !empty(pfb_filter("x.{$name}", PFB_FILTER_DOMAIN, 'pfb_domain_former_name')) && preg_match('/(^|\.)(\d+|0x[0-9a-f]*)$/D', $name) === 0;
}

/** Whether the DNSBL Whitelist or the No AAAA List used $line, a domain or, with a dot before it, also a TLD, or says nothing. */
function pfb_whitelist_former_line(string $line): bool {
	$entry = pfb_domain_former_entry($line);
	$name = trim($entry, '.');
	return $entry === '' || !str_contains($entry, '..') && pfb_domain_former_name($name) && (str_contains($name, '.') || $entry[0] === '.');
}

/** Whether the TLD Blacklist used $line, one label or more, or says nothing. */
function pfb_tld_former_line(string $line): bool {
	$entry = pfb_domain_former_entry($line);
	return $entry === '' || pfb_domain_former_name(trim($entry, '.'));
}

/**
 * $feeds and $groups with the Custom Source of $text in the group of the user's own list $name: see pfb_user_list_convert(). Without $replace, one
 * that is there already is a name that is taken.
 *
 * @return array{feeds: list<mixed>, groups: list<mixed>, name: string, id: string}
 */
function pfb_user_list_made(string $text, bool $on, string $name, array $feeds, array $groups, array $pairs, bool $replace = TRUE): array {
	$list = (PFB_USER_LISTS + PFB_USER_BLOCKS)[$name];
	$free = $name;
	for ($n = 2; !in_array(TRUE, $own = array_map(static fn(mixed $g): bool => $replace && pfb_user_list_entry($g, $feeds, $name) !== NULL && $g['aliasname'] === $free, $groups), TRUE)
		&& in_array($free, [...array_column($feeds, 'name'), ...array_column($groups, 'aliasname')], TRUE); $n++) {
		$free = "{$name}_{$n}";
	}
	$entry = ['kind' => 'feed', 'state' => $on ? 'Enabled' : 'Disabled'];
	$at = array_search(TRUE, $own, TRUE);
	if ($at !== FALSE) {
		$item = &$groups[$at]['item'][pfb_user_list_entry($groups[$at], $feeds, $name)];
		$id = pfb_entry_ref($item);
		$item = $entry + $item;
		unset($item);
		if ($list['gtype'] === 'dnsbl') {
			$groups[$at]['action'] = 'unbound';	// it can be off, which the list never was
		}
		$feed = array_search($id, array_map(static fn(mixed $f): mixed => is_array($f) ? $f['id'] ?? NULL : NULL, $feeds), TRUE);
		$feeds[$feed]['text'] = base64_encode($text);
		$free = $feeds[$feed]['name'];
	} else {
		$dnsbl = $list['gtype'] === 'dnsbl';
		$id = array_diff(array_column($pairs, 1, 0), array_column($feeds, 'id'))[$free] ?? pfb_feed_id_new();
		$feeds[] = ['id' => $id, 'name' => $free, 'text' => base64_encode($text)] + array_intersect_key($list, ['content' => TRUE]) + ['state' => 'Enabled', 'cron' => 'Weekly'];
		$groups[] = ['aliasname' => $free, 'description' => '', 'action' => $dnsbl ? 'unbound' : 'Exempt', 'sort' => $dnsbl ? 'no-sort' : 'sort']
			+ ($dnsbl ? ['block_response' => 'default', 'block_log' => 'default', 'order' => 'default', 'filter_top1m' => ''] : [])
			+ ['item' => [$entry + ['feed' => $id] + ($dnsbl ? ['action' => $list['use']] : [])]];
	}
	return ['feeds' => $feeds, 'groups' => $groups, 'name' => $free, 'id' => $id];
}

/**
 * The groups of an earlier version, whose rows are their feeds, as feeds that exist once and groups that refer to them (issue #6119). It
 * runs whenever a section of an earlier version is there: at the upgrade, after a restored backup and after a sync from such a version. The
 * groups of that type are then replaced. A feed that is there already keeps its ID, by its name or else by its source. Each stored list of
 * PFB_USER_LISTS becomes a group too, unless $lists is FALSE. A feed on Flex gets the two settings that replace it (issue #6582).
 *
 * @param array<string, mixed> $sections config paths with what is stored there: the sections of PFB_FEEDS_FORMER_SECTIONS, PFB_FEEDS_SECTIONS
 *   and PFB_GROUPS_SECTIONS, each `installedpackages/<section>/config`, `installedpackages/pfblockerngblacklist`, and the IP and the DNSBL
 *   settings, PFB_SECTIONS['ip'] and PFB_SECTIONS['dnsbl']
 * @param array<string, list<array{0: string, 1: string}>> $pairs pfb_feed_ids(): what was converted before, as a restored backup was, keeps its ID
 * @return ?array{sections: array<string, mixed>, ids: array<string, list<array{0: string, 1: string}>>, policies: array<string, string>, notes: array<string, list<string>>}
 *   NULL when nothing changes; else the sections that change, NULL for one to remove; by type, each name with the ID that has its files
 *   from now on; pfb_categories_convert()'s names for the policies; and what pfb_feeds_convert_notices() has to say
 */
function pfb_feeds_convert(array $sections, array $pairs = [], bool $lists = TRUE): ?array {
	$sections = pfb_list_scripts_star_migrate($sections) ?? $sections;
	$path = static fn(string $section): string => "installedpackages/{$section}/config";
	$list = static fn(string $section): array => is_array($sections[$path($section)] ?? NULL) ? $sections[$path($section)] : [];
	$blacklist = $sections['installedpackages/pfblockerngblacklist'] ?? NULL;
	$selected = is_array($blacklist) && is_array($blacklist['item'] ?? NULL) && array_column($blacklist['item'], 'selected') !== [];
	$dnsbl = $sections[PFB_SECTIONS['dnsbl']] ?? NULL;
	$wildcard = pfb_wildcard_blocked(is_array($dnsbl) ? $dnsbl : []);
	$changed = $ids = $policies = $notes = [];
	foreach (PFB_FEEDS_FORMER_SECTIONS as $gtype => $former) {
		if (($sections[$path($former)] ?? NULL) === NULL) {
			continue;
		}
		$conversion = new PfbFeedsConversion($gtype, $list(PFB_FEEDS_SECTIONS[$gtype]), $wildcard, $pairs[$gtype] ?? []);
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
	foreach ($lists ? PFB_USER_LISTS : [] as $name => ['gtype' => $gtype, 'section' => $section]) {
		[$feeds, $groups, $at] = [$path(PFB_FEEDS_SECTIONS[$gtype]), $path(PFB_GROUPS_SECTIONS[$gtype]), PFB_SECTIONS[$section]];
		$settings = $changed[$at] ?? $sections[$at] ?? NULL;
		$made = is_array($settings) ? pfb_user_list_convert($settings, $name, $changed[$feeds] ?? $list(PFB_FEEDS_SECTIONS[$gtype]), $changed[$groups] ?? $list(PFB_GROUPS_SECTIONS[$gtype]), $pairs[$gtype] ?? []) : NULL;
		if ($made === NULL) {
			$left = is_array($settings) && $gtype === 'dnsbl' ? pfb_user_list_taken($settings, PFB_USER_LISTS[$name]) : $settings;
			if ($left !== $settings) {
				$changed[$at] = $left;
			}
			continue;
		}
		[$changed[$feeds], $changed[$groups], $changed[$at]] = [$made['feeds'], $made['groups'], $made['settings']];
		$ids[$gtype][] = [$made['name'], $made['id']];
		$notes[$gtype === 'dnsbl' ? 'lists' : 'exempt'][] = $made['name'] . ($made['on'] ? '' : ' (off)');
		if ($made['commented']) {
			$notes['commented'][] = $made['name'];
		}
	}
	$flex = [];
	foreach (PFB_FEEDS_SECTIONS as $section) {
		$feeds = $changed[$path($section)] ?? $list($section);
		$now = pfb_feeds_without_flex($feeds, $flex);
		if ($now !== $feeds) {
			$changed[$path($section)] = $now;
		}
	}
	$notes += $flex === [] ? [] : ['flex' => $flex];
	return $changed === [] ? NULL : ['sections' => $changed, 'ids' => $ids, 'policies' => $policies, 'notes' => $notes];
}

/** @return list<string> what pfb_feeds_convert() changed that the user should know, one text for each kind */
function pfb_feeds_convert_notices(array $notes): array {
	return array_values(array_map(static function (string $what, array $names): string {
		$list = implode(', ', $names);
		return match ($what) {
			'merged'    => pfb_text('feeds.convert.merged', ['names' => $list]),
			'variants'  => pfb_text('feeds.convert.variants', ['names' => $list]),
			'renamed'   => pfb_text('feeds.convert.renamed', ['names' => $list]),
			'groups'    => pfb_text('feeds.convert.groups', ['names' => $list]),
			'weekly'    => pfb_text('feeds.convert.weekly', ['names' => $list]),
			'followed'  => pfb_text('feeds.convert.followed', ['names' => $list]),
			'exempt'    => pfb_text('feeds.convert.exempt', ['names' => $list]),
			'lists'     => pfb_text('feeds.convert.lists', ['names' => $list]),
			'commented' => pfb_text('feeds.convert.commented', ['names' => $list]),
			'flex'      => pfb_text('feeds.convert.flex', ['names' => $list]),
		};
	}, array_keys($notes), $notes));
}

/** The form of a feed's ID, and of what an entry of each other kind refers to: Core's (sharedFeeds() in go/pfb_core/settings). */
const PFB_FEED_ID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';
const PFB_ENTRY_REFS = ['feed' => PFB_FEED_ID, 'country' => '/^[A-Za-z][A-Za-z0-9_]*$/D', 'asn' => '/^AS[1-9][0-9]{0,9}$/D', 'category' => '/^[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+$/D'];
/** A line of a typed IP text that Core accepts and that is a domain name: an address with a letter has a colon. */
const PFB_TYPED_NAME = '/^(?!\s*AS\d+\s*(?:#|$))[^#:\n]*\p{L}[^#:\n]*(?:#|$)/miu';
/** Core's fields of a feed that is downloaded only, each with the value that a typed one has. */
const PFB_FEED_DOWNLOAD_FIELDS = ['catalogFeed' => '', 'state' => 'enabled', 'skipCertificateCheck' => FALSE, 'allowOldTls' => FALSE, 'format' => 'auto', 'url' => '', 'mirrors' => [], 'credentials' => '', 'credential' => '', 'basicUser' => '',
	'basicPassword' => '', 'headers' => [], 'bindAddress' => '', 'bindAddressV6' => ''];

/** What a stored entry of a group refers to, as Core's `ref`; '' for none. */
function pfb_entry_ref(mixed $entry): string {
	$cell = static fn(string $key): string => is_array($entry) && is_string($entry[$key] ?? NULL) ? $entry[$key] : '';
	return match ($cell('kind')) {
		'feed'     => $cell('feed'),
		'country'  => $cell('code'),
		'asn'      => $cell('asn'),
		'category' => "{$cell('provider')}/{$cell('category')}",
		default    => '',
	};
}

/** What a DNSBL Custom Source is a list of when it is no list of domains (issue #6162): its `content` cell, and Core's field of a feed. */
const PFB_FEED_CONTENTS = ['regex', 'tlds'];

/**
 * One stored feed of $gtype as Core's native feed, whatever is wrong with it (pfb_shared_feed_faults()). An interface without an address, or
 * that is gone, gives PFB_CORE_BIND_NONE: Core fails a download from another host and keeps the feed's list (issue #5937).
 *
 * @param callable(): array<string, array{string, string}> $interfaces
 */
function pfb_shared_feed_native(array $stored, string $gtype, callable $interfaces): array {
	$cell = static fn(string $key): string => is_scalar($stored[$key] ?? NULL) ? (string) $stored[$key] : '';
	$native = ['id' => $cell('id'), 'name' => $cell('name'), 'typed' => isset($stored['text']), 'text' => mb_scrub((string) base64_decode($cell('text')), 'UTF-8'),
		'updateFrequency' => in_array($cell('cron'), PFB_CORE_FEED_CRON, TRUE) ? $cell('cron') : 'Never', 'ownTime' => $cell('schedule_override') === 'on',
		'weekday' => pfb_core_schedule_token($stored['schedule_weekday'] ?? NULL, 1, 7, 7), 'hour' => pfb_core_schedule_token($stored['schedule_hour'] ?? NULL, 0, 23, 0),
		'minute' => pfb_core_schedule_token($stored['schedule_minute'] ?? NULL, 0, 45, 0, 15), 'preScript' => pfb_core_script_name($cell('script_pre')), 'postScript' => pfb_core_script_name($cell('script_post'))];
	if ($gtype === 'dnsbl') {
		$native['content'] = $native['typed'] && in_array($cell('content'), PFB_FEED_CONTENTS, TRUE) ? $cell('content') : 'domains';
	}
	if ($native['typed']) {
		if ($native['updateFrequency'] === 'Never' && $gtype !== 'dnsbl' && preg_match(PFB_TYPED_NAME, $native['text']) === 1) {
			$native['updateFrequency'] = 'Weekly';	// Core refuses names that are never looked up
		}
		return $native + PFB_FEED_DOWNLOAD_FIELDS;
	}
	$format = strtolower($cell('format'));
	$format = in_array($format, pfb_shared_feed_formats($gtype), TRUE) ? $format : 'auto';
	[$url, $credentials] = pfb_core_feed_url_read($cell('url'), $format);
	$bind = match ($cell('srcint')) { '' => ['', ''], 'lo0' => PFB_CORE_LOOPBACK,
		default => ($found = $interfaces()[$cell('srcint')] ?? ['', '']) === ['', ''] ? PFB_CORE_BIND_NONE : $found };
	$headers = [];
	foreach (is_array($stored['headers']['item'] ?? NULL) ? $stored['headers']['item'] : [] as $header) {
		$part = static fn(string $key): string => is_array($header) && is_string($header[$key] ?? NULL) ? $header[$key] : '';
		$headers[] = ['name' => $part('name'), 'value' => $part('value')];
	}
	$mirrors = [];
	foreach (is_array($stored['mirrors']['item'] ?? NULL) ? $stored['mirrors']['item'] : [] as $mirror) {
		if (!is_string($mirror)) {
			continue;
		}
		[$address, $login] = pfb_core_feed_url_read($mirror, $format);
		$mirrors[] = ['url' => $login === '' ? $address : pfb_feed_url_unescape($mirror, $format)];	// with its login, it is a fault
	}
	$tls = pfb_feed_tls_cells($stored);
	return $native + ['catalogFeed' => $cell('catalog_feed'), 'state' => array_search($cell('state'), PFB_CORE_FEED_STATES, TRUE) ?: 'enabled',
		'skipCertificateCheck' => in_array('skip_cert', $tls, TRUE), 'allowOldTls' => in_array('old_tls', $tls, TRUE), 'format' => $format, 'url' => $url, 'mirrors' => $mirrors,
		'credentials' => $credentials, 'credential' => $cell('credential'), 'basicUser' => $cell('basic_user'), 'basicPassword' => $cell('basic_password'), 'headers' => $headers,
		'bindAddress' => $bind[0], 'bindAddressV6' => $bind[1]];
}

/** The formats of a feed that is downloaded. @return list<string> */
function pfb_shared_feed_formats(string $gtype): array {
	return $gtype === 'dnsbl' ? ['auto', 'rsync'] : ['auto', 'regex', 'rsync'];
}

/** The checks of the fields that a feed, and an entry of an IP group, have in common, for pfb_core_object_faults(). */
function pfb_shared_script_checks(): array {
	$script = static fn(mixed $v): ?string => $v === '' || is_string($v) && pfb_core_script_name_valid($v) ? NULL
		: 'not a file name: not "." or "..", no leading "-", no "/" or control character';
	return ['preScript' => $script, 'postScript' => $script];
}

/** The check of a name that logs and reports show. */
function pfb_shared_name_check(): callable {
	return static fn(mixed $v): ?string => is_string($v) && strlen($v) <= PFB_SHARED_NAME_MAX && preg_match('/^[A-Za-z0-9_]+$/D', $v) === 1 && pfb_header_reserved_error($v) === ''
		? NULL
		: 'not a word of at most ' . PFB_SHARED_NAME_MAX . ' characters, or reserved';
}

/** @return array<string, TRUE> the IDs of the feeds that the native $entries have on: only those need an address */
function pfb_shared_feeds_on(array $entries): array {
	return array_fill_keys(array_column(array_filter($entries, static fn(mixed $e): bool => is_array($e) && ($e['kind'] ?? NULL) === 'feed'
		&& ($e['enabled'] ?? NULL) === TRUE && is_string($e['ref'] ?? NULL)), 'ref'), TRUE);
}

/**
 * The faults of one native feed of $gtype, as Core's own checks have them: Core refuses its whole settings over one feed that breaks a rule.
 *
 * @param array<string, TRUE> $on pfb_shared_feeds_on()
 * @param callable(): array<string, array{string, string}> $interfaces
 * @return list<array{field: string, message: string}>
 */
function pfb_shared_feed_faults(mixed $feed, string $gtype, string $prefix, callable $interfaces, array $on): array {
	$of = static fn(callable $valid, string $not): callable => static fn(mixed $v): ?string => $valid($v) ? NULL : $not;
	$string = $of('is_string', 'not a string');
	$bool = $of('is_bool', 'not a bool');
	$one = static fn(array $values): callable => $of(static fn(mixed $v): bool => in_array($v, $values, TRUE), 'not a valid value');
	$text = $of(static fn(mixed $v): bool => is_string($v) && preg_match('/[\p{C}<>"]/u', $v) === 0, 'holds a control character, < > or "');
	$id = $of(static fn(mixed $v): bool => is_string($v) && preg_match(PFB_FEED_ID, $v) === 1, 'not an ID');
	$faults = pfb_core_object_faults($feed, [
		'id' => $id, 'name' => pfb_shared_name_check(), 'typed' => $bool, 'text' => $string,
		'catalogFeed' => static fn(mixed $v): ?string => $v === '' ? NULL : $id($v),
		'state' => $one(['enabled', 'hold']), 'skipCertificateCheck' => $bool, 'allowOldTls' => $bool, 'updateFrequency' => $one(PFB_CORE_FEED_CRON), 'ownTime' => $bool,
		'weekday' => $one(range(1, 7)), 'hour' => $one(range(0, 23)), 'minute' => $one([0, 15, 30, 45]),
		'format' => $one(pfb_shared_feed_formats($gtype)), 'url' => $text,
		'mirrors' => $of(static fn(mixed $v): bool => is_array($v) && array_is_list($v) && array_filter($v, static fn(mixed $m): bool => !is_array($m)
			|| count($m) !== 1 || !is_string($m['url'] ?? NULL) || $m['url'] === '' || $text($m['url']) !== NULL) === [], 'not a list of addresses'),
		'credentials' => $text,
		'credential' => $of(static fn(mixed $v): bool => is_string($v) && preg_match('/^[A-Za-z0-9_-]{0,64}$/D', $v) === 1, 'not a valid value'),
		'basicUser' => $string, 'basicPassword' => $string, 'bindAddress' => $string, 'bindAddressV6' => $string,
		'headers' => $of(static fn(mixed $v): bool => is_array($v) && array_is_list($v) && array_filter($v, static fn(mixed $h): bool => !is_array($h)
			|| count($h) !== 2 || !is_string($h['name'] ?? NULL) || !is_string($h['value'] ?? NULL)) === [], 'not a list of name and value'),
	] + ($gtype === 'dnsbl' ? ['content' => $one(['domains', ...PFB_FEED_CONTENTS])] : []) + pfb_shared_script_checks(), $prefix);
	if ($faults !== [] || !is_array($feed)) {
		return $faults;
	}
	$fault = static fn(string $field, string $message): array => [['field' => "{$prefix}.{$field}", 'message' => $message]];
	if ($feed['typed']) {
		foreach (PFB_FEED_DOWNLOAD_FIELDS as $field => $none) {
			if ($feed[$field] !== $none) {
				return $fault($field, 'a feed whose content is typed has none');
			}
		}
		return [];
	}
	$credential = pfb_text_english(static fn(): ?string => pfb_core_feed_credential_fault($feed));	// a fault goes to the log
	$mirror_fault = static function () use ($feed, $prefix): array {
		if ($feed['mirrors'] === []) {
			return [];
		}
		if ($feed['credentials'] !== '' || $feed['credential'] !== '' || $feed['basicUser'] !== '' || $feed['basicPassword'] !== '' || $feed['headers'] !== []) {
			return [['field' => "{$prefix}.mirrors", 'message' => 'a feed with credentials, headers or a credential set has no mirrors']];
		}
		$seen = [$feed['url'] => TRUE];
		foreach ($feed['mirrors'] as $i => $m) {
			$u = $m['url'];
			if (isset($seen[$u])) {
				return [['field' => "{$prefix}.mirrors[{$i}].url", 'message' => 'repeats an earlier address']];
			}
			$seen[$u] = TRUE;
			if (pfb_core_feed_url_read(pfb_core_feed_url_stored($u, '', $feed['format']), $feed['format']) !== [$u, '']) {
				return [['field' => "{$prefix}.mirrors[{$i}].url", 'message' => 'does not read back as written: no userinfo, a local path is a file:/// url, and &amp; is &']];
			}
		}
		return [];
	};
	return match (TRUE) {
		$feed['text'] !== ''                => $fault('text', 'a feed that is downloaded has none'),
		($feed['content'] ?? 'domains') !== 'domains' => $fault('content', 'a feed that is downloaded has none'),
		$feed['catalogFeed'] === $feed['id'] => $fault('catalogFeed', 'a feed is no variant of itself'),
		$credential !== NULL                => $fault('credential', $credential),
		$feed['credential'] !== '' && $feed['skipCertificateCheck'] => $fault('skipCertificateCheck', 'a feed with a credential set has none'),
		$feed['credential'] !== '' && $feed['allowOldTls'] => $fault('allowOldTls', 'a feed with a credential set has none'),
		isset($on[$feed['id']]) && ($feed['url'] === '' || str_contains($feed['url'], '_API_KEY_'))
			=> $fault('url', 'needs an address without the _API_KEY_ placeholder while a group has it on'),
		pfb_core_feed_url_read(pfb_core_feed_url_stored($feed['url'], $feed['credentials'], $feed['format']), $feed['format']) !== [$feed['url'], $feed['credentials']]
			=> $fault('url', 'does not read back as written: credentials need a scheme:// url without userinfo, a local path is a file:/// url, and &amp; is &'),
		[$feed['bindAddress'], $feed['bindAddressV6']] !== PFB_CORE_BIND_NONE && pfb_core_bind_interface([$feed['bindAddress'], $feed['bindAddressV6']], $interfaces) === NULL
			=> $fault('bindAddress', 'no interface has this IPv4 address and the IPv6 address of bindAddressV6'),
		default                             => $mirror_fault(),
	};
}

/** What an entry of a DNSBL group does with its domains: Core's `action`, and the stored one (No AAAA: issue #6168). */
const PFB_ENTRY_ACTIONS = ['deny' => 'Deny', 'permit' => 'Permit', 'noaaaa' => 'NoAAAA'];

/** The action of an entry of a DNSBL group, one of PFB_ENTRY_ACTIONS: it blocks when it has none of them. */
function pfb_entry_action(mixed $entry): string {
	$action = is_array($entry) ? $entry['action'] ?? NULL : NULL;
	return in_array($action, PFB_ENTRY_ACTIONS, TRUE) ? $action : 'Deny';
}

/** Whether an entry of the feed $feed, stored or native, can have the action No AAAA: a Custom Source of domains or of TLDs, as Core has it. */
function pfb_feed_takes_no_aaaa(array $feed): bool {
	return ($feed['typed'] ?? isset($feed['text'])) && ($feed['content'] ?? '') !== 'regex';
}

/** One stored entry of a $gtype group as Core's native entry, whatever is wrong with it (pfb_shared_entry_faults()). */
function pfb_shared_entry_native(mixed $stored, string $gtype): array {
	$cell = static fn(string $key): string => is_array($stored) && is_string($stored[$key] ?? NULL) ? $stored[$key] : '';
	$native = ['kind' => $cell('kind'), 'ref' => pfb_entry_ref($stored), 'enabled' => $cell('state') !== 'Disabled'];
	return $native + ($gtype === 'dnsbl' ? ['action' => strtolower(pfb_entry_action($stored))]
		: ($cell('kind') === 'feed' ? ['name' => '', 'preScript' => '', 'postScript' => '']
			: ['name' => $cell('name'), 'preScript' => pfb_core_script_name($cell('script_pre')), 'postScript' => pfb_core_script_name($cell('script_post'))]));
}

/**
 * The faults of one native entry of a $gtype group, but for what it shares with the entries before it.
 *
 * @param array<string, string> $names the names of the type's feeds, by ID
 * @param array<string, bool> $noaaaa by ID, whether the feed can have the action No AAAA
 * @return list<array{field: string, message: string}>
 */
function pfb_shared_entry_faults(mixed $entry, string $gtype, string $prefix, array $names, array $noaaaa): array {
	$kind = is_array($entry) && in_array($entry['kind'] ?? NULL, $gtype === 'dnsbl' ? ['feed', 'category'] : ['feed', 'country', 'asn'], TRUE) ? $entry['kind'] : '';
	$ref = static fn(mixed $v): ?string => match (TRUE) {
		!is_string($v) || $kind !== '' && preg_match(PFB_ENTRY_REFS[$kind], $v) !== 1 => 'not what an entry of this kind refers to',
		$kind === 'feed' && !isset($names[$v])                                        => 'no feed of this type has this ID',
		default                                                                       => NULL,
	};
	$fields = ['kind' => static fn(): ?string => $kind === '' ? 'not a valid value' : NULL, 'ref' => $ref,
		'enabled' => static fn(mixed $v): ?string => is_bool($v) ? NULL : 'not a bool'];
	$named = in_array($kind, ['country', 'asn'], TRUE);
	$none = static fn(mixed $v): ?string => $v === '' ? NULL : 'only a country and an AS number have it: a feed has its own';
	$fields += $gtype === 'dnsbl' ? ['action' => static fn(mixed $v): ?string => match (TRUE) {
		!is_string($v) || !isset(PFB_ENTRY_ACTIONS[$v])                      => 'not a valid value',
		$v === 'noaaaa' && !($noaaaa[is_array($entry) && is_string($entry['ref'] ?? NULL) ? $entry['ref'] : ''] ?? FALSE) => 'only for a Custom List of domains or TLDs',
		default                                                              => NULL,
	}]
		: ($named ? ['name' => pfb_shared_name_check()] + pfb_shared_script_checks() : ['name' => $none, 'preScript' => $none, 'postScript' => $none]);
	return pfb_core_object_faults($entry, $fields, $prefix);
}

/** @return list<mixed> the stored feeds ($what 0) or groups ($what 1) of $projection */
function pfb_shared_feeds_stored(string $projection, int $what): array {
	$section = config_get_path('installedpackages/' . [PFB_FEEDS_SECTIONS, PFB_GROUPS_SECTIONS][$what][substr($projection, 6)] . '/config', []);
	return is_array($section) ? array_values($section) : [];
}

/**
 * config.xml's feeds and groups of $projection (`feeds/ipv4`, `feeds/ipv6` or `feeds/dnsbl`) as Core's native ones, issue #6119. What Core
 * would refuse all of its settings over is left out: a feed or an entry with a fault, the second of two with one ID, name or `ref`, and an
 * entry whose feed is left out.
 *
 * @param callable(): array<string, array{string, string}> $interfaces realif => its IPv4 and IPv6 address
 * @param bool $asked whether it is Core that is asked about a save: an entry on No AAAA that cannot have it then stays, for Core to refuse
 * @return array{feeds: array<int, array<string, mixed>>, groups: array<int, array<string, mixed>>} keyed by the place in the stored section,
 *   and so are a group's `entries`
 */
function pfb_core_shared_feeds(string $projection, callable $interfaces, bool $asked = FALSE): array {
	$gtype = substr($projection, 6);
	$feeds = $names = $groups = $taken = $entries = [];
	foreach (pfb_shared_feeds_stored($projection, 1) as $stored) {
		foreach (is_array($stored) && is_array($stored['item'] ?? NULL) ? $stored['item'] : [] as $item) {
			$entries[] = pfb_shared_entry_native($item, $gtype);
		}
	}
	$on = pfb_shared_feeds_on($entries);
	$noaaaa = [];
	foreach (pfb_shared_feeds_stored($projection, 0) as $n => $stored) {
		$feed = pfb_shared_feed_native(is_array($stored) ? $stored : [], $gtype, $interfaces);
		if (pfb_shared_feed_faults($feed, $gtype, '', $interfaces, $on) === [] && !isset($names[$feed['id']]) && !in_array($feed['name'], $names, TRUE)) {
			$feeds[$n] = $feed;
			$names[$feed['id']] = $feed['name'];
			$noaaaa[$feed['id']] = pfb_feed_takes_no_aaaa($feed);
		}
	}
	foreach (pfb_shared_feeds_stored($projection, 1) as $n => $stored) {
		$name = $stored['aliasname'] ?? NULL;
		// Core strips what is no word character from a name (issue #3977), and a reserved name of before stays (issue #4593)
		if (!is_array($stored) || !is_string($name) || $name === '' || strlen($name) > ($gtype === 'dnsbl' ? PFB_SHARED_NAME_MAX : 24) || isset($taken[$name])) {
			continue;
		}
		$taken[$name] = TRUE;
		$group = ['name' => $name, 'action' => pfb_group_action_valid($stored['action'] ?? NULL, $gtype) ? $stored['action'] : 'Disabled'];
		if ($gtype === 'ipv4') {
			$group['cidrLimit'] = pfb_core_schedule_token($stored['suppression_cidr'] ?? NULL, 0, 32, 0);
		}
		if ($gtype !== 'dnsbl') {
			$group['listClass'] = pfb_core_list_class($group['action'], $stored);
		}
		$group['entries'] = $shown = [];
		foreach (is_array($stored['item'] ?? NULL) ? $stored['item'] : [] as $i => $item) {
			$entry = pfb_shared_entry_native($item, $gtype);
			$shows = $names[$entry['ref']] ?? $entry['name'] ?? $entry['ref'];
			$noaaaa = $asked ? [$entry['ref'] => TRUE] : $noaaaa;
			if (pfb_shared_entry_faults($entry, $gtype, '', $names, $noaaaa) === [] && !in_array($entry['ref'], array_column($group['entries'], 'ref'), TRUE) && !isset($shown[$shows])) {
				$group['entries'][$i] = $entry;
				$shown[$shows] = TRUE;
			}
		}
		$groups[$n] = $group;
	}
	return ['feeds' => $feeds, 'groups' => $groups];
}

/**
 * The stored groups of $gtype (`ipv4` or `ipv6`) that have an alias, as Core makes a set of them: on, with an entry that is on, and not Exempt. Each by its
 * place, without its description and its entries, with `lists`, the names of the lists that it uses. The groups of an Update's start
 * (pfb_update_settings_with()) are these already.
 *
 * @param ?callable(): array<string, array{string, string}> $interfaces as pfb_core_shared_feeds(); NULL: those of the firewall
 * @return array<int, array<string, mixed>>
 */
function pfb_ip_alias_groups(string $gtype, ?callable $interfaces = NULL): array {
	$stored = config_get_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config', []);
	$stored = is_array($stored) ? $stored : [];
	if (array_column($stored, 'lists') !== []) {
		return $stored;
	}
	['feeds' => $feeds, 'groups' => $groups] = pfb_core_shared_feeds("feeds/{$gtype}", $interfaces ?? 'pfb_core_interface_addresses');
	$names = array_column($feeds, 'name', 'id');
	$found = [];
	foreach ($groups as $n => $group) {
		$on = in_array($group['action'], ['Disabled', 'Exempt'], TRUE) ? [] : array_filter($group['entries'], static fn(array $entry): bool => $entry['enabled']);
		if ($on !== []) {
			$found[$n] = array_diff_key($stored[$n], ['description' => 0, 'item' => 0])
				+ ['lists' => array_values(array_map(static fn(array $entry): string => $names[$entry['ref']] ?? $entry['name'], $on))];
		}
	}
	return $found;
}

/** @return list<string> the addresses and networks typed in $text, a range as its networks, as Core's typedNetworks() has them */
function pfb_exempt_typed(string $text, string $gtype): array {
	$valid = $gtype === 'ipv4' ? 'validate_ipv4' : 'validate_ipv6';
	$rows = [];
	foreach (explode("\n", $text) as $line) {
		$entry = pfb_strip(explode('#', $line, 2)[0]);
		$ends = explode('-', $entry);
		if (count($ends) === 2 && strpbrk($entry, '/%') === FALSE && $valid($ends[0]) && $valid($ends[1])) {
			array_push($rows, ...(strcmp(inet_pton($ends[0]), inet_pton($ends[1])) <= 0 ? ip_range_to_subnet_array($ends[0], $ends[1]) : []));
		} elseif ($valid($entry) && !preg_match('#/0\d|%#', $entry)) {	// Core takes no prefix length with a zero before it, and no zone
			$rows[] = $entry;
		}
	}
	return $rows;
}

/**
 * Of the addresses $ips, those that an Exempt group of $gtype holds: Core's exemptions() in go/pfb_core/update. What the user typed counts as
 * the settings have it, everything else by the lists that the last Update parsed, whose files have the stems of Core's feedset package.
 *
 * @param list<string> $ips
 * @return array<string, true>
 */
function pfb_exempt_ips(string $gtype, array $ips): array {
	global $pfb;
	$ips = array_combine($ips, array_map('inet_pton', $ips));
	$held = $masked = [];
	$shared = $ips === [] ? ['feeds' => [], 'groups' => []] : pfb_core_shared_feeds("feeds/{$gtype}", 'pfb_core_interface_addresses');
	$typed = array_column(array_filter($shared['feeds'], static fn(array $f): bool => $f['typed'] && "{$f['preScript']}{$f['postScript']}" === ''), 'text', 'id');
	foreach ($shared['groups'] as $group) {
		foreach ($group['action'] === 'Exempt' ? $group['entries'] : [] as $entry) {
			if (!$entry['enabled']) {
				continue;
			}
			$scripts = "{$entry['preScript']}\0{$entry['postScript']}";
			$stem = $entry['kind'] === 'feed' ? $entry['ref'] : "{$entry['kind']}-{$entry['ref']}" . ($scripts === "\0" ? '' : '-' . substr(hash('sha256', $scripts), 0, 8));
			$file = "{$pfb['origdir']}/{$stem}" . ($gtype === 'ipv6' ? '-v6' : '') . '.parsed.ip';
			$text = $entry['kind'] === 'feed' ? $typed[$entry['ref']] ?? NULL : NULL;
			$rows = $text === NULL ? [] : pfb_exempt_typed($text, $gtype);
			$list = ($text === NULL || preg_match(PFB_TYPED_NAME, $text) === 1) && is_file($file) ? @fopen($file, 'r') : FALSE;
			while (($row = array_pop($rows) ?? ($list === FALSE ? FALSE : fgets($list))) !== FALSE) {
				[$address, $bits] = explode('/', trim($row), 2) + [1 => (string) PFB_EXEMPT_BITS[$gtype][1]];
				$network = @inet_pton($address);
				if ($network === FALSE || !ctype_digit($bits) || (int) $bits < PFB_EXEMPT_BITS[$gtype][0] || (int) $bits > PFB_EXEMPT_BITS[$gtype][1]) {
					continue;
				}
				$mask = str_pad(str_repeat("\xff", intdiv((int) $bits, 8)) . chr(0xff00 >> (int) $bits % 8 & 0xff), strlen($network) + 1, "\0");
				$masked[$bits] ??= array_map(static fn(string $ip): string => $ip & $mask, $ips);
				$held += array_fill_keys(array_keys($masked[$bits], $network & $mask, TRUE), TRUE);
			}
			if ($list !== FALSE) {
				fclose($list);
			}
		}
	}
	return $held;
}

/**
 * The faults of Core's $value for a feed projection: exactly `feeds` and `groups` within the rules that the read keeps, and no feed that takes
 * the ID or name of a stored one that the read left out, which would then be there twice.
 *
 * @param callable(): array<string, array{string, string}> $interfaces
 * @return list<array{field: string, message: string}>
 */
function pfb_core_shared_feeds_faults(mixed $value, string $projection, callable $interfaces): array {
	$gtype = substr($projection, 6);
	$list = static fn(mixed $v): ?string => is_array($v) && array_is_list($v) ? NULL : 'not a list';
	$faults = pfb_core_object_faults($value, ['feeds' => $list, 'groups' => $list], $projection);
	if ($faults !== [] || !is_array($value)) {
		return $faults;
	}
	$now = pfb_core_shared_feeds($projection, $interfaces)['feeds'];
	$hidden = array_filter(array_diff_key(pfb_shared_feeds_stored($projection, 0), $now), 'is_array');
	$unbound = array_column(array_filter($now, static fn(array $feed): bool => $feed['bindAddress'] === PFB_CORE_BIND_NONE[0]), 'id');
	$on = pfb_shared_feeds_on(array_merge([], ...array_map(static fn(mixed $g): array => is_array($g) && is_array($g['entries'] ?? NULL) ? array_values($g['entries']) : [], $value['groups'])));
	$names = $taken = $noaaaa = [];
	foreach ($value['feeds'] as $i => $feed) {
		$prefix = "{$projection}.feeds[{$i}]";
		$own = pfb_shared_feed_faults($feed, $gtype, $prefix, $interfaces, $on);
		if ($own === [] && $feed['bindAddress'] === PFB_CORE_BIND_NONE[0] && !in_array($feed['id'], $unbound, TRUE)) {
			$own = [['field' => "{$prefix}.bindAddress", 'message' => 'only for a stored feed whose interface has no address']];
		}
		if ($own !== []) {
			$faults = [...$faults, ...$own];
			continue;
		}
		foreach (['id' => isset($names[$feed['id']]), 'name' => in_array($feed['name'], $names, TRUE)] as $field => $twice) {
			if ($twice || in_array($feed[$field], array_diff(array_column($hidden, $field), array_column($now, $field)), TRUE)) {
				$faults[] = ['field' => "{$prefix}.{$field}", 'message' => $twice ? 'not unique' : 'a stored feed that Core cannot use has it: edit or remove that one on the Feeds page'];
			}
		}
		$names[$feed['id']] = $feed['name'];
		$noaaaa[$feed['id']] = pfb_feed_takes_no_aaaa($feed);
	}
	$fields = [
		'name'    => static fn(mixed $v): ?string => pfb_core_feed_name_valid($v, $gtype) ? NULL : 'not a word of at most ' . ($gtype === 'dnsbl' ? PFB_SHARED_NAME_MAX : 24) . ' characters',
		'action'  => static fn(mixed $v): ?string => pfb_group_action_valid($v, $gtype) ? NULL : 'not a valid value',
		'entries' => $list,
	] + ($gtype === 'ipv4' ? ['cidrLimit' => static fn(mixed $v): ?string => is_int($v) && $v >= 0 && $v <= 32 ? NULL : 'not an integer from 0 to 32'] : [])
		// Derived from the stored keys that the Outpost owns (pfb_core_list_class()): checked and never stored
		+ ($gtype === 'dnsbl' ? [] : ['listClass' => static fn(mixed $v): ?string => in_array($v, PFB_CORE_LIST_CLASSES, TRUE) ? NULL : 'not a valid value']);
	foreach ($value['groups'] as $i => $group) {
		$prefix = "{$projection}.groups[{$i}]";
		$own = pfb_core_object_faults($group, $fields, $prefix);
		if ($own !== []) {
			$faults = [...$faults, ...$own];
			continue;
		}
		if (isset($taken[$group['name']])) {
			$faults[] = ['field' => "{$prefix}.name", 'message' => 'not unique'];
		}
		$taken[$group['name']] = TRUE;
		$refs = [];
		foreach ($group['entries'] as $j => $entry) {
			$own = pfb_shared_entry_faults($entry, $gtype, "{$prefix}.entries[{$j}]", $names, $noaaaa);
			if ($own === [] && isset($refs[$entry['ref']])) {
				$own[] = ['field' => "{$prefix}.entries[{$j}].ref", 'message' => 'not unique in its group'];
			}
			$faults = [...$faults, ...$own];
			$refs[$own === [] ? $entry['ref'] : ''] = TRUE;
		}
	}
	return $faults;
}

/**
 * Issue #6548: a fault for each IP group whose action $wanted changes to one that the summary refuses for its stored settings
 * (pfb_group_action_errors()). The stored group of each is the one that the merge gives it (pfb_core_merge_keyed()); a stored action stays.
 *
 * @param array{feeds: list<array<string, mixed>>, groups: list<array<string, mixed>>} $wanted a value pfb_core_shared_feeds_faults() accepts
 * @param callable(): array<string, array{string, string}> $interfaces
 * @param array<string, string> $renamed as pfb_core_shared_feeds_merge() takes it
 * @return list<array{field: string, message: string}>
 */
function pfb_core_shared_feeds_permit_faults(string $projection, array $wanted, callable $interfaces, array $renamed = []): array {
	$groups = pfb_shared_feeds_stored($projection, 1);
	$now = pfb_core_shared_feeds($projection, $interfaces)['groups'];
	$faults = [];
	$i = 0;
	pfb_core_merge_keyed($groups, $now, $wanted['groups'], 'name', 'aliasname', static function (?int $n, array $group) use ($groups, $now, $projection, &$faults, &$i): array {
		if ($group['action'] !== ($n === NULL ? NULL : $now[$n]['action'])) {
			foreach (pfb_group_action_errors(substr($projection, 6), $group['action'], $n === NULL ? [] : $groups[$n]) as $open) {
				$faults[] = ['field' => "{$projection}.groups[{$i}].action", 'message' => $open];
			}
		}
		$i++;
		return [];
	}, $renamed);
	return $faults;
}

/** $stored with the cells of the fields of $wanted that differ from $was, each `field => [cell, value]` of $cells; a value '' or [] is no cell. */
function pfb_shared_cells_patch(array $stored, array $was, array $wanted, array $cells): array {
	foreach ($cells as $field => [$cell, $value]) {
		if (array_key_exists($field, $wanted) && $wanted[$field] !== ($was[$field] ?? NULL)) {
			unset($stored[$cell]);
			if ($value !== '' && $value !== []) {
				$stored[$cell] = $value;
			}
		}
	}
	return $stored;
}

/**
 * The stored feeds and groups of $projection with Core's $wanted ones merged in: a feed is matched by its ID, a group by its name and an
 * entry by its `ref` (pfb_core_merge_keyed()). Of each, only the cells whose native value differs are written; what the read left out stays.
 *
 * @param array{feeds: list<array<string, mixed>>, groups: list<array<string, mixed>>} $wanted a value pfb_core_shared_feeds_faults() accepts
 * @param callable(): array<string, array{string, string}> $interfaces
 * @param array<string, string> $renamed stored group name => the name Core sanitised it to, '' for a group it left out (issue #3977)
 * @return ?array<string, list<mixed>> the sections that change, by path; NULL for none
 */
function pfb_core_shared_feeds_merge(string $projection, array $wanted, callable $interfaces, array $renamed = []): ?array {
	$gtype = substr($projection, 6);
	[$feeds, $groups] = [pfb_shared_feeds_stored($projection, 0), pfb_shared_feeds_stored($projection, 1)];
	$now = pfb_core_shared_feeds($projection, $interfaces);
	$new = ['ownTime' => FALSE, 'weekday' => 7, 'hour' => 0, 'minute' => 0, 'text' => '', 'content' => 'domains'] + PFB_FEED_DOWNLOAD_FIELDS;	// what a new feed stores no cell for
	unset($new['state'], $new['format']);
	$merged_feeds = pfb_core_merge_keyed($feeds, $now['feeds'], $wanted['feeds'], 'id', 'id', static function (?int $n, array $feed) use ($feeds, $now, $new, $interfaces): array {
		$same = $n !== NULL && $feed['typed'] === $now['feeds'][$n]['typed'];
		$was = $same ? $now['feeds'][$n] : ($feed['typed'] ? array_diff_key($new, ['text' => '']) : $new);
		$url = pfb_core_feed_url_stored($feed['url'], $feed['credentials'], $feed['format']);
		$srcint = (string) pfb_core_bind_interface([$feed['bindAddress'], $feed['bindAddressV6']], $interfaces);
		$mirrors = $feed['mirrors'] === [] ? '' : ['item' => array_map(static fn(array $m): string => pfb_core_feed_url_stored($m['url'], '', $feed['format']), $feed['mirrors'])];
		$stored = pfb_shared_cells_patch($same ? $feeds[$n] : [], $was, $feed['typed'] ? array_diff_key($feed, ['format' => '']) : $feed, [
			'id' => ['id', $feed['id']], 'catalogFeed' => ['catalog_feed', $feed['catalogFeed']], 'name' => ['name', $feed['name']], 'text' => ['text', base64_encode($feed['text'])],
			'content' => ['content', ($feed['content'] ?? 'domains') === 'domains' ? '' : $feed['content']], 'url' => ['url', $url], 'mirrors' => ['mirrors', $mirrors], 'credentials' => ['url', $url], 'format' => ['format', $feed['format']], 'credential' => ['credential', $feed['credential']],
			'basicUser' => ['basic_user', $feed['basicUser']], 'basicPassword' => ['basic_password', $feed['basicPassword']],
			'headers' => ['headers', $feed['headers'] === [] ? '' : ['item' => $feed['headers']]], 'bindAddress' => ['srcint', $srcint], 'bindAddressV6' => ['srcint', $srcint],
			'preScript' => ['script_pre', $feed['preScript']], 'postScript' => ['script_post', $feed['postScript']], 'state' => ['state', PFB_CORE_FEED_STATES[$feed['state']]],
			'skipCertificateCheck' => ['skip_cert', $feed['skipCertificateCheck'] ? 'on' : ''], 'allowOldTls' => ['old_tls', $feed['allowOldTls'] ? 'on' : ''],
			'updateFrequency' => ['cron', $feed['updateFrequency']], 'ownTime' => ['schedule_override', $feed['ownTime'] ? 'on' : ''], 'weekday' => ['schedule_weekday', (string) $feed['weekday']],
			'hour' => ['schedule_hour', (string) $feed['hour']], 'minute' => ['schedule_minute', (string) $feed['minute']]]);
		return $feed['typed'] ? $stored + ['text' => ''] : $stored;	// the cell says that it is typed
	});
	$merged_groups = pfb_core_merge_keyed($groups, $now['groups'], $wanted['groups'], 'name', 'aliasname', static function (?int $n, array $group) use ($groups, $now, $gtype): array {
		$was = $n === NULL ? ['entries' => []] : $now['groups'][$n];
		$blank = $gtype === 'dnsbl' ? ['block_response' => 'default', 'block_log' => 'default'] : [];	// a new group follows the global settings
		$stored = pfb_shared_cells_patch($n === NULL ? $blank : $groups[$n], $was, $group, ['name' => ['aliasname', $group['name']], 'action' => ['action', $group['action']],
			'cidrLimit' => ['suppression_cidr', ($group['cidrLimit'] ?? 0) === 0 ? 'Disabled' : (string) $group['cidrLimit']]]);
		$items = is_array($stored['item'] ?? NULL) ? $stored['item'] : [];
		$keyed = array_map(static fn(mixed $item): mixed => is_array($item) ? ['ref' => pfb_entry_ref($item)] + $item : $item, $items);
		$merged = pfb_core_merge_keyed($keyed, $was['entries'], $group['entries'], 'ref', 'ref', static function (?int $i, array $entry) use ($items, $was): array {
			[$provider, $category] = array_pad(explode('/', $entry['ref'], 2), 2, '');
			$ref = match ($entry['kind']) {
				'feed'    => ['feed' => $entry['ref']],
				'country' => ['code' => $entry['ref']],
				'asn'     => ['asn' => $entry['ref']],
				default   => ['provider' => $provider, 'category' => $category],
			};
			return ($i === NULL ? ['kind' => $entry['kind']] + $ref : []) + pfb_shared_cells_patch($i === NULL ? [] : $items[$i],
				$i === NULL ? ['name' => '', 'preScript' => '', 'postScript' => ''] : $was['entries'][$i], $entry, [
				'name' => ['name', $entry['name'] ?? ''], 'enabled' => ['state', $entry['enabled'] ? 'Enabled' : 'Disabled'], 'action' => ['action', PFB_ENTRY_ACTIONS[$entry['action'] ?? ''] ?? ''],
				'preScript' => ['script_pre', $entry['preScript'] ?? ''], 'postScript' => ['script_post', $entry['postScript'] ?? '']]);
		});
		$merged = array_map(static fn(mixed $item): mixed => is_array($item) ? array_diff_key($item, ['ref' => '']) : $item, $merged);
		return $merged === array_values($items) ? $stored : ['item' => $merged] + $stored;
	}, $renamed);
	$changed = [];
	foreach ([[PFB_FEEDS_SECTIONS, $feeds, $merged_feeds], [PFB_GROUPS_SECTIONS, $groups, $merged_groups]] as [$sections, $stored, $merged]) {
		if ($merged !== $stored) {
			$changed["installedpackages/{$sections[$gtype]}/config"] = $merged;
		}
	}
	return $changed === [] ? NULL : $changed;
}

/** Which files and which state in Core's folders are now a feed's: the Outpost keeps it, and a settings read gives it to Core (`feedIds`). */
function pfb_feed_ids_file(): string {
	global $pfb;
	return "{$pfb['outpostdir']}/feed_ids.json";
}

/** @return array<string, list<array{0: string, 1: string}>> by type, each former name or ID with the ID that followed, in order; [] for none */
function pfb_feed_ids(): array {
	$file = pfb_feed_ids_file();
	$ids = is_file($file) ? json_decode((string) @file_get_contents($file), TRUE) : NULL;
	$pair = static fn(mixed $p): bool => is_array($p) && array_keys($p) === [0, 1] && is_string($p[0]) && is_string($p[1]);
	return is_array($ids) && array_diff_key($ids, PFB_FEEDS_SECTIONS) === []
		&& array_filter($ids, static fn(mixed $list): bool => !is_array($list) || !array_is_list($list) || array_filter($list, $pair) !== $list) === [] ? $ids : [];
}

/**
 * Add the pairs $new, by type, to the stored ones.
 *
 * @param array<string, list<array{0: string, 1: string}>> $new
 */
function pfb_feed_ids_add(array $new): bool {
	$ids = $was = pfb_feed_ids();
	foreach ($new as $gtype => $pairs) {
		foreach ($pairs as $pair) {
			if (!in_array($pair, $ids[$gtype] ?? [], TRUE)) {
				$ids[$gtype][] = $pair;
			}
		}
	}
	if ($ids === $was) {
		return TRUE;
	}
	$file = pfb_feed_ids_file();
	$tmp = "{$file}." . bin2hex(random_bytes(4));	// a reader sees all of it or none
	if (@file_put_contents($tmp, json_encode($ids, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)) !== FALSE && @rename($tmp, $file)) {
		return TRUE;
	}
	@unlink($tmp);
	pfb_logger("\nThe new IDs of the feeds could not be recorded [ {$file} ]: Core downloads those feeds again\n", 1);
	return FALSE;
}

/**
 * The stored text of the client policies with the group of a provider's categories beside each group that has the provider's title.
 *
 * @param array<string, string> $names that group by the title, as pfb_categories_convert() has them
 * @return ?string NULL when nothing changes
 */
function pfb_policy_clients_with_categories(string $stored, array $names): ?string {
	if ($stored === '' || $names === []) {
		return NULL;
	}
	$clients = pfb_core_policy_clients_settings($stored);
	$also = static fn(array $groups): array => array_map(static fn(string $g): array => ['group' => $g], array_values(array_unique(array_merge([],
		...array_map(static fn(array $g): array => [$g['group'], ...array_filter([$names[$g['group']] ?? ''])], $groups)))));
	$wanted = ['policyOnlyGroups' => $also($clients['policyOnlyGroups']),
		'policies' => array_map(static fn(array $p): array => ['dnsblGroups' => $also($p['dnsblGroups'])] + $p, $clients['policies'])] + $clients;
	return $wanted == $clients ? NULL : pfb_core_policy_clients_stored(pfb_core_table_ordered($wanted, pfb_core_policy_clients_fields()));
}

/**
 * Convert the groups of an earlier version that are stored (pfb_feeds_convert()), with one write of config.xml. The pairs come first: a
 * configuration with a new ID that no pair names would have Core download that feed again, Hold or not.
 *
 * @return bool FALSE when config.xml could not be written: it is as it was
 */
function pfb_feeds_convert_stored(): bool {
	$path = static fn(string $section): string => "installedpackages/{$section}/config";
	$former = array_map($path, array_values(PFB_FEEDS_FORMER_SECTIONS));
	// The EasyList page of 2.x becomes a DNSBL group in these migrations.
	if (array_filter([...$former, 'installedpackages/pfblockerngdnsbleasylist'], static fn(string $p): bool => config_get_path($p) !== NULL) !== []) {
		// Core can ask before the installer runs these: what they change must be there before the conversion. Core reads what is printed as its answer.
		$said = '';
		ob_start(static function (string $text) use (&$said): string {
			$said .= $text;
			return '';
		});
		try {
			pfb_run_migrations($former);
		} finally {
			ob_end_clean();
		}
		if ($said !== '') {
			pfb_logger("{$said}\n", 1);
		}
	}
	$paths = [...$former, ...array_map($path, [...array_values(PFB_FEEDS_SECTIONS), ...array_values(PFB_GROUPS_SECTIONS)]), 'installedpackages/pfblockerngblacklist', PFB_SECTIONS['dnsbl'], PFB_SECTIONS['ip']];
	$stored = array_filter(array_combine($paths, array_map(static fn(string $p): mixed => config_get_path($p), $paths)), static fn(mixed $v): bool => $v !== NULL);
	$converted = pfb_feeds_convert($stored, pfb_feed_ids());
	$block = pfb_dnsbl_block_migrate(array_replace($stored, $converted['sections'] ?? []));	// issue #6583
	$scope = PFB_SECTIONS['sync'] . '/syncscope';
	$former = config_get_path($scope) === 'policy';
	if ($converted === NULL && $block === NULL && !$former) {
		return TRUE;
	}
	$converted ??= ['sections' => [], 'ids' => [], 'policies' => [], 'notes' => []];
	$converted['sections'] = array_replace($converted['sections'], $block ?? []);
	return pfb_sync_receive_kept(static fn(): bool => pfb_feeds_convert_write($converted, $former));
}

/** Store what pfb_feeds_convert_stored() converted. @return bool FALSE when config.xml could not be written */
function pfb_feeds_convert_write(array $converted, bool $former): bool {
	if ($former) {
		PfbConfig::writeSystem('sync/syncscope', PFB_SYNC_POLICY);
	}
	pfb_feed_ids_add($converted['ids']);
	foreach ($converted['sections'] as $path => $section) {
		if ($section === NULL) {
			config_del_path(dirname($path));
		} else {
			PfbConfig::writeSectionRawSystem($path, $section);
		}
	}
	$clients = pfb_policy_clients_with_categories(pfb_core_table_text('dnsbl/pfb_client_policies'), $converted['policies']);
	if ($clients !== NULL) {
		PfbConfig::writeSystem('dnsbl/pfb_client_policies', $clients);
	}
	if (pfb_dns_config_write_failed(write_config('pfBlockerNG: converted the groups, lists and settings of an earlier version (issues #6119, #6162, #6582, #6583)'))) {
		pfb_logger("\nThe stored groups are of an earlier version, and could not be converted: config.xml could not be written\n", 2);
		return FALSE;
	}
	foreach (pfb_feeds_convert_notices($converted['notes']) as $notice) {
		file_notice('pfBlockerNG Feeds', "pfBlockerNG: {$notice}", 'pfBlockerNG', '/pfblockerng/pfblockerng_feeds.php', 1);
	}
	return TRUE;
}

/**
 * $value, a synced section of an earlier version as it came over the wire, with '' for each empty array: nothing but text, lists of maps at
 * `config`, `row` and `item`, and the headers of a feed.
 *
 * @throws \InvalidArgumentException for any other shape
 */
function pfb_sync_former_checked(string $section, mixed $value): array {
	$bad = static fn(): never => throw new \InvalidArgumentException("pfb_sync_incoming_now: invalid incoming value in {$section}");
	$map = static function (mixed $node, string ...$lists) use (&$map, $bad): array {
		$out = [];
		foreach (is_array($node) ? $node : $bad() as $key => $cell) {
			if (in_array((string) $key, $lists, TRUE) && $cell !== '' && $cell !== []) {
				$inner = $key === 'config' ? ['row', 'item'] : ['headers'];
				$cell = $key === 'headers' ? ['item' => array_map(static fn(mixed $h): array => $map($h), is_array($cell['item'] ?? NULL) ? $cell['item'] : $bad())]
					: array_values(array_map(static fn(mixed $row): array => $row === '' ? [] : $map($row, ...$inner), is_array($cell) ? $cell : $bad()));
			} elseif ($cell === []) {
				$cell = '';
			} elseif (!is_string($cell)) {
				$bad();
			}
			$out[$key] = $cell;
		}
		return $out;
	};
	return $map($value, 'config', 'item');
}

/**
 * $incoming (bare section name => received subtree) with the groups and categories of an earlier version as feeds and groups of this one. A
 * feed that this node has keeps its ID, by its name or its source, so a repeated payload changes nothing; one that no group uses is not
 * from the sender, and is left out.
 *
 * @param array<string, mixed> $current this node's sections of feeds, and its DNSBL settings for a payload without the sender's
 * @param bool $whole whether a section that is not there is one that the sender does not have, as in a policy
 * @return array<string, mixed>
 * @throws \InvalidArgumentException
 */
function pfb_sync_incoming_now(array $incoming, array $current, bool $whole = FALSE): array {
	$former = array_intersect_key($incoming, array_flip(PFB_FEEDS_FORMER_SECTIONS));
	$path = static fn(string $section): string => "installedpackages/{$section}" . ($section === 'pfblockerngblacklist' ? '' : '/config');
	$sections = [];
	foreach ($former as $section => $value) {
		$sections[$path($section)] = pfb_sync_former_checked($section, $value === '' ? [] : $value)['config'] ?? [];
	}
	$items = $incoming['pfblockerngblacklist']['item'] ?? NULL;
	if (is_array($items) && array_column($items, 'selected') !== []) {
		$blacklist = pfb_sync_former_checked('pfblockerngblacklist', $incoming['pfblockerngblacklist']);
		foreach ($blacklist['item'] as $item) {
			if (!is_string($item['xml'] ?? NULL)) {
				throw new \InvalidArgumentException('pfb_sync_incoming_now: invalid incoming value in pfblockerngblacklist');
			}
		}
		$sections[$path('pfblockerngblacklist')] = $blacklist;
	}
	if ($sections === []) {
		return pfb_sync_incoming_block(pfb_sync_incoming_feeds(pfb_sync_incoming_lists($incoming, $current, $whole)));
	}
	foreach (PFB_FEEDS_SECTIONS as $section) {
		$sections[$path($section)] = pfb_feeds_without_flex(is_array($current[$section]['config'] ?? NULL) ? $current[$section]['config'] : []);	// or the conversion would change, and so return, a type that was not sent
	}
	$sections[PFB_SECTIONS['dnsbl']] = $incoming['pfblockerngdnsblsettings']['config'][0] ?? $current['pfblockerngdnsblsettings']['config'][0] ?? [];
	$converted = pfb_feeds_convert(array_map(static fn(mixed $list): array => is_array($list) ? $list : [], $sections), lists: FALSE);
	$now = array_diff_key($incoming, $former);
	$clients = array_get_path($now, 'pfblockerngdnsblsettings/config/0/pfb_client_policies');
	$clients = is_string($clients) ? pfb_policy_clients_with_categories($clients, $converted['policies'] ?? []) : NULL;
	if ($clients !== NULL) {
		array_set_path($now, 'pfblockerngdnsblsettings/config/0/pfb_client_policies', $clients);
	}
	foreach ($converted['sections'] ?? [] as $at => $value) {
		$section = explode('/', $at)[1];
		if ($value !== NULL) {
			$now[$section] = $section === 'pfblockerngblacklist' ? $value : ['config' => $value];
		}
	}
	foreach (PFB_FEEDS_SECTIONS as $gtype => $section) {
		if (isset($now[$section]['config'])) {
			$used = array_column(array_merge([], ...array_column($now[PFB_GROUPS_SECTIONS[$gtype]]['config'] ?? [], 'item')), 'feed', 'feed');
			$now[$section]['config'] = array_values(array_filter($now[$section]['config'], static fn(array $feed): bool => isset($used[$feed['id']])));
		}
	}
	return pfb_sync_incoming_block(pfb_sync_incoming_feeds(pfb_sync_incoming_lists($now, $current, $whole)));
}

/** $incoming with its feeds without the Download Mode Flex (pfb_feeds_without_flex()). */
function pfb_sync_incoming_feeds(array $incoming): array {
	foreach (PFB_FEEDS_SECTIONS as $section) {
		if (is_array($incoming[$section]['config'] ?? NULL)) {
			$incoming[$section]['config'] = pfb_feeds_without_flex($incoming[$section]['config']);
		}
	}
	return $incoming;
}

/**
 * $incoming with the setting for the answer and the logging of blocked names that an earlier version sends as two (issue #6583). Groups
 * without the DNSBL settings (the scope 'lists') are split alone, as with a mode: 4.0 offered the old value `enabled` for a group, so it is a choice there.
 * Such a payload does not tell 3.x from 4.0, so a group of 3.x that followed the global setting is taken as that choice too.
 *
 * @throws \InvalidArgumentException for an old value that is no text
 */
function pfb_sync_incoming_block(array $incoming): array {
	[$settings, $groups] = [PFB_SECTIONS['dnsbl'], 'installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config'];
	$sent = ['installedpackages' => $incoming];
	$sections = array_map(static fn(mixed $cells): array => is_array($cells) ? $cells : [], [$settings => array_get_path($sent, $settings), $groups => array_get_path($sent, $groups)]);
	foreach ([$sections[$settings]['global_log'] ?? '', ...array_column($sections[$groups], 'logging')] as $old) {
		if (!is_string($old) && $old !== []) {	// an empty value comes as [] over the wire
			throw new \InvalidArgumentException('pfb_sync_incoming_block: invalid incoming value for the logging of blocked names');
		}
	}
	$changed = pfb_dnsbl_block_migrate(array_filter($sections) + [$settings => ['global_log_mode' => 'default']]) ?? [];
	foreach ($changed as $path => $section) {
		array_set_path($sent, $path, $section);
	}
	return $sent['installedpackages'];
}

/** @return list<array<string, mixed>> the feeds or groups in $section, none when it is not there or is text */
function pfb_sync_rows(array $sections, string $section): array {
	return is_array($sections[$section]['config'] ?? NULL) ? array_values(array_filter($sections[$section]['config'], 'is_array')) : [];
}

/**
 * $incoming with each list of PFB_USER_LISTS that a sender of an earlier version has as a group (issue #6162): beside the sender's groups, or
 * beside this node's $current ones when the sender sends none of that type and that does not say that it has none ($whole). There, a list that
 * the sender emptied takes the group away that it was here, unless the user gave that another entry.
 */
function pfb_sync_incoming_lists(array $incoming, array $current, bool $whole): array {
	$sent = $incoming;
	$cells = static fn(array $list): ?array => is_array($cells = $sent[explode('/', PFB_SECTIONS[$list['section']])[1]]['config'][0] ?? NULL) ? $cells : NULL;
	$emptied = [];
	foreach (PFB_USER_LISTS as $name => $list) {
		if ($cells($list) === NULL) {
			continue;
		}
		[$feeds, $groups, $section] = [PFB_FEEDS_SECTIONS[$list['gtype']], PFB_GROUPS_SECTIONS[$list['gtype']], explode('/', PFB_SECTIONS[$list['section']])[1]];
		$from = $whole || isset($incoming[$feeds]) || isset($incoming[$groups]) ? $incoming : $current;
		$typed = array_filter(pfb_sync_rows($current, $feeds), static fn(array $f): bool => isset($f['text'], $f['name'], $f['id']));
		$made = pfb_user_list_convert($incoming[$section]['config'][0], $name, pfb_sync_rows($from, $feeds), pfb_sync_rows($from, $groups), array_map(static fn(array $f): array => [$f['name'], $f['id']], $typed));
		if ($made !== NULL) {
			[$incoming[$feeds], $incoming[$groups], $incoming[$section]['config'][0]] = [['config' => $made['feeds']], ['config' => $made['groups']], $made['settings']];
			continue;
		}
		if ($list['gtype'] === 'dnsbl') {
			$incoming[$section]['config'][0] = pfb_user_list_taken($incoming[$section]['config'][0], $list);
		}
		if (!$whole && pfb_user_list_cell($cells($list), $list['keys'], NULL) !== NULL && in_array($sent[$feeds] ?? '', ['', []], TRUE) && in_array($sent[$groups] ?? '', ['', []], TRUE)) {
			$emptied[$name] = [$feeds, $groups];
		}
	}
	foreach ($emptied as $name => [$feeds, $groups]) {
		$from = ($incoming[$groups] ?? '') === ($sent[$groups] ?? '') ? $current : $incoming;
		[$here, $left] = [pfb_sync_rows($from, $feeds), pfb_sync_rows($from, $groups)];
		$at = array_key_first(array_filter($left, static fn(array $g): bool => count(is_array($g['item'] ?? NULL) ? $g['item'] : []) === 1 && pfb_user_list_entry($g, $here, $name) !== NULL));
		if ($at !== NULL) {
			$id = pfb_entry_ref(reset($left[$at]['item']));
			unset($left[$at]);
			$used = array_map('pfb_entry_ref', array_merge([], ...array_filter(array_column($left, 'item'), 'is_array')));
			$incoming[$groups] = ['config' => array_values($left)];
			$incoming[$feeds] = ['config' => array_values(array_filter($here, static fn(array $f): bool => ($f['id'] ?? NULL) !== $id || in_array($id, $used, TRUE)))];
		}
	}
	return $incoming;
}

/**
 * $incoming, for a type of which it has groups without the settings (the scope 'lists'), with this node's $current Exempt groups and groups of PFB_USER_LISTS in
 * place of the sender's: those lists were settings (issue #6162). A source here is one of the sender's when it is the same feed of the
 * catalog, or when nothing that decides its content differs but the schedule, and a Custom Source also has the same name, by which its list is known; otherwise it stays a source of its own. A type of which the sender has no groups stays as it is here.
 */
function pfb_sync_lists_local(array $incoming, array $current): array {
	foreach (PFB_FEEDS_SECTIONS as $gtype => $section) {
		if (isset($incoming[$gtype === 'dnsbl' ? 'pfblockerngdnsblsettings' : 'pfblockerngipsettings'])) {
			continue;
		}
		$in = PFB_GROUPS_SECTIONS[$gtype];
		if (in_array($incoming[$in] ?? '', ['', []], TRUE)) {
			unset($incoming[$section], $incoming[$in]);
			continue;
		}
		$names = array_keys(array_filter(PFB_USER_LISTS, static fn(array $list): bool => $list['gtype'] === $gtype));
		$list = static fn(array $sections): \Closure => static fn(array $g): bool => ($g['action'] ?? NULL) === 'Exempt'
			|| array_filter($names, static fn(string $name): bool => pfb_user_list_entry($g, pfb_sync_rows($sections, $section), $name) !== NULL) !== [];
		$theirs = $list($incoming);
		$used = static fn(array $groups): array => array_column(array_merge([], ...array_filter(array_column($groups, 'item'), 'is_array')), 'feed', 'feed');
		$sent = pfb_sync_rows($incoming, $in);
		$own = array_filter(pfb_sync_rows($current, $in), $list($current));
		$mine = $used($own);
		if ($own === [] && array_filter($sent, $theirs) === []) {
			continue;
		}
		$free = static fn(string $name, array $taken, int $max): string => in_array($name, $taken, TRUE) ? pfb_feed_free_name(substr($name, 0, $max - 3), $taken) : $name;
		$groups = array_values(array_filter($sent, static fn(array $g): bool => !$theirs($g)));
		$gone = array_diff_key($used(array_filter($sent, $theirs)), $used($groups));
		$feeds = array_values(array_filter(pfb_sync_rows($incoming, $section), static fn(array $f): bool => !isset($gone[$f['id'] ?? ''])));
		$catalog = pfb_catalog_feeds($gtype);
		$content = static fn(array $f): array => !isset($f['text']) && isset($catalog[$f['id']]) ? [$f['id']]
			: array_map(static fn(string $cell): mixed => $f[$cell] ?? '', [...(isset($f['text']) ? ['name'] : []), 'text', 'content', 'url', 'mirrors', 'format', 'state', 'srcint', ...array_values(PFB_FEED_TLS_CELLS), ...PFB_FEED_CREDENTIAL_CELLS, ...PFB_FEED_SCRIPT_CELLS]);
		$known = array_map($content, array_column(array_filter($feeds, static fn(array $f): bool => isset($f['id'], $f['name'])), NULL, 'id'));
		$now = [];	// the ID of each source here => the one that it has from now on
		foreach (array_filter(pfb_sync_rows($current, $section), static fn(array $f): bool => isset($mine[$f['id'] ?? ''])) as $feed) {
			$id = array_search($content($feed), $known, TRUE);
			if ($id === FALSE) {
				$id = in_array($feed['id'], array_column($feeds, 'id'), TRUE) ? pfb_feed_id_new() : $feed['id'];
				$feeds[] = ['id' => $id, 'name' => $free($feed['name'], array_column($feeds, 'name'), PFB_FEED_NAME_MAX)] + $feed;
			}
			unset($known[$id]);	// two sources here never become one: one of them can be off
			$now[$feed['id']] = $id;
		}
		foreach ($own as $group) {
			$group['aliasname'] = $free($group['aliasname'], array_column($groups, 'aliasname'), $gtype === 'dnsbl' ? PFB_FEED_NAME_MAX : 24);
			foreach (is_array($group['item'] ?? NULL) ? $group['item'] : [] as $n => $item) {
				if (isset($item['feed'], $now[$item['feed']])) {
					$group['item'][$n]['feed'] = $now[$item['feed']];
				}
			}
			$groups[] = $group;
		}
		[$incoming[$section], $incoming[$in]] = [['config' => $feeds], ['config' => $groups]];
	}
	return $incoming;
}

/**
 * This node's $current sections with the sender's ID for each feed that both have by name and neither has by ID: a feed of the user's own
 * got another random ID on each node that was upgraded by itself. What is wrong with $incoming is for the merge to refuse.
 *
 * @return array{0: array<string, mixed>, 1: array<string, list<array{0: string, 1: string}>>} the sections, and by type each ID with the one that followed
 */
function pfb_sync_feeds_adopt(array $incoming, array $current): array {
	$ids = [];
	$feeds = static fn(array $sections, string $section): array => array_filter(is_array($sections[$section]['config'] ?? NULL) ? $sections[$section]['config'] : [],
		static fn(mixed $f): bool => is_array($f) && is_string($f['id'] ?? NULL) && preg_match(PFB_FEED_ID, $f['id']) === 1 && is_string($f['name'] ?? NULL));
	foreach (PFB_FEEDS_SECTIONS as $gtype => $section) {
		$sent = array_column($feeds($incoming, $section), 'name', 'id');
		$here = array_column($feeds($current, $section), 'name', 'id');
		$new = array_flip(array_diff_key($sent, $here));	// name => ID
		foreach ($feeds($current, $section) as $n => $feed) {
			if (isset($new[$feed['name']]) && !isset($sent[$feed['id']])) {
				$ids[$gtype][] = [$feed['id'], $new[$feed['name']]];
				$current[$section]['config'][$n]['id'] = $new[$feed['name']];
			}
		}
	}
	return [$current, $ids];
}
