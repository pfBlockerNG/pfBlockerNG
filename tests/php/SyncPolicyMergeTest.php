<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/SyncPolicyFixtureTrait.php';

/**
 * Issue #3451 — pfb_sync_policy_merge(): the pure receive-side merge of an incoming policy
 * snapshot into the receiver's current sections (docs/specs/xmlrpc-per-field-sync.md,
 * "Receive merge"). Policy content follows the sender; local content never changes.
 *
 * Every expectation is written out as a literal tree (assertSame is key-order and type
 * sensitive). Receiver locals carry the visible sentinel LOCAL-SENTINEL-*, sender-injected
 * locals carry EVIL*, so a leak in either direction shows in the failure diff.
 *
 * Hostile-input refusals live in SyncPolicyMergeRefusalTest.
 */
#[CoversFunction('pfb_sync_policy_merge')]
final class SyncPolicyMergeTest extends TestCase
{
	use SyncPolicyFixtureTrait;

	private const NEW1 = ' lead/trail space ';
	private const NEW2 = '007';
	private const NEW3 = 'MiXeD';

	/** @return array<string,mixed> */
	private function merge(array $incoming, array $current): array
	{
		return $this->assertNoDiagnostics(static fn (): array => pfb_sync_policy_merge($incoming, $current));
	}

	// ---- section catalogue -------------------------------------------------------------

	/** @return 'S'|'G'|'M'|'F'|'B' */
	private static function kind(string $section): string
	{
		return match (TRUE) {
			in_array($section, ['pfblockerng', 'pfblockerngipsettings', 'pfblockerngdnsblsettings'], TRUE) => 'S',
			in_array($section, ['pfblockernglistsv4', 'pfblockernglistsv6', 'pfblockerngdnsbl'], TRUE) => 'G',
			$section === 'pfblockerngblacklist' => 'B',
			in_array($section, ['pfblockerngglobal', 'pfblockerngsafesearch'], TRUE) => 'F',
			default => 'M',
		};
	}

	/**
	 * keys: 7 policy keys (1-3 replaced, 4 absent from incoming, 5 sent as [], 6 sent as '',
	 * 7 new on the receiver). head/tail: receiver-local keys before/after the policy keys.
	 * fixed: policy keys identical on both sides (the G identity key).
	 *
	 * @return array{keys: list<string>, head: list<string>, tail: list<string>, fixed: array<string,string>}
	 */
	private static function spec(string $section): array
	{
		$generic = ['action', 'cron', 'logging', 'dow', 'description', 'format', 'detail'];
		$none    = ['head' => [], 'tail' => [], 'fixed' => []];

		return match ($section) {
			'pfblockerng' => [
				'keys' => ['pfb_keep', 'pfb_scheduled_feed_updates', 'pfb_schedule_weekday', 'pfb_schedule_hour',
					'pfb_schedule_minute', 'skipfeed', 'pfb_agg_types'],
				'head' => ['log_syslog'], 'tail' => ['zz_unknown'], 'fixed' => [],
			],
			'pfblockerngipsettings' => [
				'keys' => ['v4suppression', 'v6suppression', 'suppression', 'enable_dup', 'enable_agg', 'enable_log',
					'enable_float'],
				'head' => ['maxmind_key'], 'tail' => ['zz_unknown'], 'fixed' => [],
			],
			'pfblockerngdnsblsettings' => [
				'keys' => ['pfb_dnsbl', 'pfb_dnsbl_parse_mode', 'top1m_enable', 'top1m_source', 'top1m_count', 'global_log',
					'pfb_idn_block_malicious'],
				'head' => ['top1m_token'], 'tail' => ['zz_unknown', 'dnsbl_webpage'], 'fixed' => [],
			],
			'pfblockernglistsv4', 'pfblockernglistsv6', 'pfblockerngdnsbl' => [
				'keys' => $generic,
				'head' => ['srcint'], 'tail' => ['agateway_in', 'agateway_out'],
				'fixed' => ['aliasname' => 'GRP'],
			],
			'pfblockerngglobal' => [
				'keys' => ['feed_foo', 'feed_alt_foo', 'feed_bar', 'feed_alt_bar', 'feed_baz', 'feed_alt_baz', 'feed_qux'],
				'head' => ['alertrefresh'], 'tail' => ['widget-pfblockerng'], 'fixed' => [],
			],
			'pfblockerngsafesearch' => [
				'keys' => ['safesearch_enable', 'safesearch_youtube', 'safesearch_doh', 'safesearch_doh_list',
					'safesearch_bing', 'safesearch_google', 'safesearch_yandex'],
			] + $none,
			'pfblockerngblacklist' => [
				'keys' => ['blacklist_enable', 'blacklist_freq', 'blacklist_lang', 'blacklist_logging',
					'blacklist_selected', 'blacklist_tld', 'blacklist_misc'],
			] + $none,
			default => ['keys' => $generic, 'head' => ['agateway_in'], 'tail' => ['agateway_out'], 'fixed' => []],
		};
	}

	/** @param list<string> $keys @return array<string,string> */
	private static function locals(string $section, array $keys): array
	{
		$out = [];
		foreach ($keys as $key) {
			$out[$key] = "LOCAL-SENTINEL-{$section}-{$key}";
		}
		return $out;
	}

	/** @param list<string> $keys @return array<string,string> */
	private static function hostile(array $keys): array
	{
		$out = [];
		foreach ($keys as $key) {
			$out[$key] = match ($key) {
				'srcint'      => 'wan; rm -rf /',
				'agateway_in' => 'EVIL_GW',
				default       => "EVIL-{$key}",
			};
		}
		return $out;
	}

	/** @return array<string,mixed> incoming map of one section's policy keys */
	private static function incMap(string $section): array
	{
		$sp = self::spec($section);
		[$k1, $k2, $k3, , $k5, $k6, $k7] = $sp['keys'];
		return $sp['fixed'] + [
			$k6 => '', $k1 => self::NEW1, $k2 => self::NEW2, $k3 => self::NEW3, $k5 => [], $k7 => "NEW-{$k7}",
		];
	}

	/** @return array<string,mixed> */
	private static function curMap(string $section): array
	{
		$sp  = self::spec($section);
		$map = self::locals($section, $sp['head']) + $sp['fixed'];
		foreach (array_slice($sp['keys'], 0, 6) as $key) {
			$map[$key] = "OLD-{$key}";
		}
		return $map + self::locals($section, $sp['tail']);
	}

	/** @return array<string,mixed> */
	private static function expMap(string $section): array
	{
		$sp = self::spec($section);
		[$k1, $k2, $k3, , $k5, $k6, $k7] = $sp['keys'];
		return self::locals($section, $sp['head']) + $sp['fixed']
			+ [$k1 => self::NEW1, $k2 => self::NEW2, $k3 => self::NEW3, $k5 => '', $k6 => '']
			+ self::locals($section, $sp['tail'])
			+ [$k7 => "NEW-{$k7}"];
	}

	/** @return array<string,mixed> */
	private static function place(string $section, array $map, bool $hooks = FALSE): array
	{
		$tree = in_array(self::kind($section), ['S', 'G', 'M'], TRUE) ? ['config' => [0 => $map]] : $map;
		if ($hooks && $section === 'pfblockerng') {
			$tree['hooks'] = ['row' => [0 => ['script' => 'HOOK-SENTINEL']]];
		}
		return $tree;
	}

	/** @return array<string,mixed> the policy map inside a merged section */
	private static function mapOf(string $section, array $out): array
	{
		return in_array(self::kind($section), ['S', 'G', 'M'], TRUE) ? $out[$section]['config'][0] : $out[$section];
	}

	/** Receiver content left after the sender sent nothing for $section. */
	private static function localsOnly(string $section): array
	{
		if (self::kind($section) === 'G') {
			return [];
		}
		$sp = self::spec($section);
		return self::place($section, self::locals($section, array_merge($sp['head'], $sp['tail'])), TRUE);
	}

	// ---- providers ---------------------------------------------------------------------

	/** @return array<string,array{string}> */
	public static function allSections(): array
	{
		$out = [];
		foreach (pfblockerng_sync_sections(TRUE) as $section) {
			$out[$section] = [$section];
		}
		return $out;
	}

	/** @return array<string,array{string}> */
	public static function sectionsWithLocals(): array
	{
		return array_filter(self::allSections(), static fn (array $row): bool => self::spec($row[0])['head'] !== []);
	}

	/** @return array<string,array{string}> */
	public static function groupSections(): array
	{
		return array_filter(self::allSections(), static fn (array $row): bool => self::kind($row[0]) === 'G');
	}

	/** @return array<string,array{string}> */
	public static function mapSections(): array
	{
		return array_filter(self::allSections(), static fn (array $row): bool => self::kind($row[0]) === 'M');
	}

	// ---- guards --------------------------------------------------------------------------

	public function testCatalogueMatchesTheRegistryAndTheNineteenSections(): void
	{
		$this->assertCount(19, pfblockerng_sync_sections(TRUE));
		$registry = pfb_cfg_registry();
		$alias    = ['pfblockerng' => 'gen', 'pfblockerngipsettings' => 'ip', 'pfblockerngdnsblsettings' => 'dnsbl'];
		foreach ($alias as $section => $prefix) {
			$sp = self::spec($section);
			foreach ($sp['keys'] as $key) {
				$this->assertSame('policy', $registry["{$prefix}/{$key}"]['sync'] ?? NULL, "{$prefix}/{$key} must be registry policy");
			}
		}
		foreach (['gen/log_syslog', 'ip/maxmind_key', 'dnsbl/top1m_token'] as $key) {
			$this->assertSame('local', $registry[$key]['sync'] ?? NULL, "{$key} must be registry local");
		}
	}

	// ---- row 1: per section ---------------------------------------------------------------

	#[DataProvider('allSections')]
	public function testPolicyFollowsSenderAndLocalsStayInPlace(string $section): void
	{
		$out = $this->merge(
			[$section => self::place($section, self::incMap($section))],
			[$section => self::place($section, self::curMap($section), TRUE)]
		);
		$this->assertSame([$section => self::place($section, self::expMap($section), TRUE)], $out);
	}

	#[DataProvider('allSections')]
	public function testChangedValuesAreByteExactAbsentKeyDeletedEmptyFormsNormalised(string $section): void
	{
		$out = self::mapOf($section, $this->merge(
			[$section => self::place($section, self::incMap($section))],
			[$section => self::place($section, self::curMap($section), TRUE)]
		));
		[$k1, $k2, $k3, $k4, $k5, $k6, $k7] = self::spec($section)['keys'];
		$this->assertSame(' lead/trail space ', $out[$k1]);
		$this->assertSame('007', $out[$k2]);
		$this->assertSame('MiXeD', $out[$k3]);
		$this->assertArrayNotHasKey($k4, $out, 'a policy key absent from incoming is deleted');
		$this->assertArrayHasKey($k5, $out, '[] is present, not deleted');
		$this->assertSame('', $out[$k5], 'the [] wire sentinel becomes an empty string');
		$this->assertSame('', $out[$k6], 'an explicit empty string is kept');
		$this->assertSame("NEW-{$k7}", $out[$k7]);
	}

	#[DataProvider('allSections')]
	public function testMissingIncomingSectionDropsPolicyKeepsLocals(string $section): void
	{
		$out = $this->merge([], [$section => self::place($section, self::curMap($section), TRUE)]);
		$this->assertSame([$section => self::localsOnly($section)], $out);
	}

	#[DataProvider('allSections')]
	public function testEmptyIncomingSectionDropsPolicyKeepsLocals(string $section): void
	{
		$out = $this->merge([$section => []], [$section => self::place($section, self::curMap($section), TRUE)]);
		$this->assertSame([$section => self::localsOnly($section)], $out);
	}

	public function testSettingsSectionsKeepUnknownHookAndForeignKeysExactly(): void
	{
		$cur = [
			'pfblockerng' => ['config' => [0 => ['pfb_keep' => 'old', 'zz_unknown' => 'U1', 'log_syslog' => 'L1']],
				'hooks' => ['row' => [0 => ['script' => 'HOOK-SENTINEL']]]],
			'pfblockerngdnsblsettings' => ['config' => [0 => ['pfb_dnsbl' => 'old', 'dnsbl_webpage' => 'dnsbl_custom.php',
				'top1m_token' => 'SECRET-top1m']]],
		];
		$out = $this->merge([], $cur);
		$this->assertSame([
			'pfblockerng' => ['config' => [0 => ['zz_unknown' => 'U1', 'log_syslog' => 'L1']],
				'hooks' => ['row' => [0 => ['script' => 'HOOK-SENTINEL']]]],
			'pfblockerngdnsblsettings' => ['config' => [0 => ['dnsbl_webpage' => 'dnsbl_custom.php',
				'top1m_token' => 'SECRET-top1m']]],
		], $out);
	}

	// ---- row 2: injected locals ignored -----------------------------------------------------

	#[DataProvider('sectionsWithLocals')]
	public function testInjectedLocalsAreIgnoredAndNeverCreated(string $section): void
	{
		$sp   = self::spec($section);
		[$k1, $k2] = $sp['keys'];
		$cur  = self::place($section, self::locals($section, $sp['head']) + $sp['fixed'] + [$k1 => 'OLD1', $k2 => 'OLD2'], TRUE);
		$inc  = self::place($section, $sp['fixed'] + self::hostile($sp['head']) + [$k1 => self::NEW1]
			+ self::hostile($sp['tail']) + [$k2 => self::NEW2]);
		if ($section === 'pfblockerng') {
			$inc['hooks'] = ['row' => [0 => ['script' => 'EVIL-HOOK']]];
		}
		$exp = self::place($section, self::locals($section, $sp['head']) + $sp['fixed'] + [$k1 => self::NEW1, $k2 => self::NEW2], TRUE);

		$out = $this->merge([$section => $inc], [$section => $cur]);
		$this->assertSame([$section => $exp], $out);
		$this->assertStringNotContainsString('EVIL', serialize($out));
		$this->assertStringNotContainsString('rm -rf', serialize($out));
	}

	// ---- key names are payload content: only canonical keys can be classified -----------------

	// Core lower-cases element names on reload, so `Username` would become the receiver's `username`.
	public function testCaseVariantsOfLocalKeysAreIgnoredAndNeverCreated(): void
	{
		$row = static fn (array $extra): array => ['aliasname' => 'GRP', 'action' => 'Deny_Inbound'] + $extra;
		$cur = [
			'pfblockernglistsv4'   => self::gsec([0 => $row(['srcint' => 'LOCAL-SENTINEL-srcint'])]),
			'pfblockernglistsv6'   => self::gsec([0 => $row([])]),
			'pfblockerngblacklist' => self::blCurrent()['pfblockerngblacklist'],
			'pfblockerngglobal'    => ['alertrefresh' => 'LOCAL-SENTINEL-alert'],
		];
		$inc = [
			'pfblockernglistsv4'   => self::gsec([0 => $row(['SRCINT' => 'EVIL-iface', 'Script_Pre' => 'EVIL-script'])]),
			'pfblockernglistsv6'   => self::gsec([0 => $row(['SRCINT' => 'EVIL-iface'])]),
			'pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
				0 => self::bitem('shallalist', '', ['Username' => 'EVIL-user', 'PASSWORD' => 'EVIL-pass']),
				1 => self::bitem('ut1'),
				2 => self::bitem('newlist', '', ['USERNAME' => 'EVIL-user']),
			]],
			'pfblockerngglobal'    => ['ALERTREFRESH' => 'EVIL-alert', 'FEED_UPPER' => 'EVIL-feed', 'feed_a' => 'on'],
		];

		$out = $this->merge($inc, $cur);
		$this->assertSame([
			'pfblockernglistsv4'   => self::gsec([0 => $row(['srcint' => 'LOCAL-SENTINEL-srcint'])]),
			'pfblockernglistsv6'   => self::gsec([0 => $row([])]),
			'pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
				0 => self::bitem('shallalist', '', self::secrets('shalla')),
				1 => self::bitem('ut1', '', self::secrets('ut1')),
				2 => self::bitem('newlist', '', ['username' => '', 'password' => '']),
			]],
			'pfblockerngglobal'    => ['alertrefresh' => 'LOCAL-SENTINEL-alert', 'feed_a' => 'on'],
		], $out);
		$this->assertStringNotContainsString('EVIL', serialize($out));
	}

	/** @return array<string,array{string}> */
	public static function hostileKeySuffixes(): array
	{
		return [
			'angle brackets' => ['<x>'], 'tag close' => ['</feed_a></pfblockerngglobal><pfblockerngsync><syncscope>x'],
			'space' => [' x'], 'ampersand' => ['&x'], 'newline' => ["\nx"], 'uppercase' => ['X'], 'slash' => ['/x'],
			'quote' => ['"x'], 'umlaut' => ['é'], 'nul byte' => ["\0x"], 'trailing newline' => ["\n"],
		];
	}

	/** @return array<string,mixed> */
	private static function keyFixture(bool $receiver): array
	{
		$row = ['aliasname' => 'GRP', 'action' => 'Deny_Inbound', 'row' => [0 => ['format' => 'auto', 'url' => 'https://feeds.example/x']]];
		return [
			'pfblockernglistsv4'    => self::gsec([0 => $row + ($receiver ? ['srcint' => 'LOCAL-SENTINEL-srcint'] : [])]),
			'pfblockerngafrica'     => ['config' => [0 => ['action' => 'Deny_Inbound']]],
			'pfblockerngblacklist'  => ['blacklist_enable' => 'on', 'item' => [0 => self::bitem('shallalist', '', $receiver ? self::secrets('shalla') : [])]],
			'pfblockerngglobal'     => ['feed_a' => 'on'],
			'pfblockerngsafesearch' => ['safesearch_enable' => 'on'],
		];
	}

	// Spec step 3: a payload key the receiver cannot classify is ignored. Anything outside [a-z0-9_.-] is
	// unclassifiable at every depth, whatever the key is prefixed with and whatever it carries.
	#[DataProvider('hostileKeySuffixes')]
	public function testNonCanonicalKeysAreIgnoredAtEveryDepth(string $suffix): void
	{
		$row = ['aliasname' => 'OTHER', 'action' => 'Deny_Inbound'];
		// [section, parent path, key prefix, value]
		$positions = [
			['pfblockerngglobal', [], 'feed_', 'EVILVALUE'],
			['pfblockerngsafesearch', [], 'safesearch_', 'EVILVALUE'],
			['pfblockerngblacklist', [], 'blacklist_', 'EVILVALUE'],
			['pfblockerngblacklist', ['item', 0], 'ti', 'EVILVALUE'],
			['pfblockerngblacklist', ['item'], 'r', self::bitem('evilvalue')],
			['pfblockernglistsv4', ['config', 0], 'act', 'EVILVALUE'],
			['pfblockernglistsv4', ['config', 0, 'row', 0], 'ur', 'EVILVALUE'],
			['pfblockernglistsv4', ['config'], 'r', $row],
			['pfblockernglistsv4', ['config'], 'r', ['aliasname' => 'GRP', 'action' => 'EVILVALUE']],
			['pfblockernglistsv4', ['config'], 'r', ['aliasname' => 'bad alias', 'action' => 'EVILVALUE']],
			['pfblockernglistsv4', ['config', 0, 'row'], 'f', ['format' => 'auto', 'url' => 'EVILVALUE']],
			['pfblockerngafrica', ['config', 0], 'act', 'EVILVALUE'],
		];
		$cur  = self::keyFixture(TRUE);
		$base = $this->merge(self::keyFixture(FALSE), $cur);

		foreach ($positions as [$section, $path, $prefix, $value]) {
			$key = $prefix . $suffix;
			$inc = self::keyFixture(FALSE);
			self::setPath($inc, array_merge([$section], $path, [$key]), $value);

			$out = $this->merge($inc, $cur);
			$this->assertSame($base, $out, "{$section}/" . implode('/', $path) . ": key {$key} must not change the result");
			$this->assertStringNotContainsString($key, serialize($out));
			$this->assertStringNotContainsString('EVILVALUE', serialize($out));
		}
	}

	/** @return array<string,array{string}> */
	public static function nonElementNameKeys(): array
	{
		return ['leading digit' => ['1x'], 'leading hyphen' => ['-x'], 'leading dot' => ['.x'], 'zero' => ['0'],
			'digits' => ['5'], 'empty' => ['']];
	}

	// config.xml element names must start with a letter or underscore; a bare digit is only a list position.
	#[DataProvider('nonElementNameKeys')]
	public function testKeysThatAreNotXmlElementNamesAreIgnored(string $key): void
	{
		$positions = [
			['pfblockerngsafesearch', []], ['pfblockerngblacklist', []], ['pfblockerngblacklist', ['item', 0]],
			['pfblockernglistsv4', ['config', 0]], ['pfblockernglistsv4', ['config', 0, 'row', 0]],
			['pfblockerngafrica', ['config', 0]],
		];
		$cur  = self::keyFixture(TRUE);
		$base = $this->merge(self::keyFixture(FALSE), $cur);

		foreach ($positions as [$section, $path]) {
			$inc = self::keyFixture(FALSE);
			self::setPath($inc, array_merge([$section], $path, [$key]), 'EVILVALUE');

			$out = $this->merge($inc, $cur);
			$this->assertSame($base, $out, "{$section}/" . implode('/', $path) . ": key '{$key}' must not change the result");
			$this->assertStringNotContainsString('EVILVALUE', serialize($out));
		}
	}

	// A trailing newline must not let a local key through the canonical-key check.
	public function testLocalKeysWithATrailingNewlineAreIgnored(): void
	{
		$cur = self::keyFixture(TRUE);
		$inc = self::keyFixture(FALSE);
		$inc['pfblockerngblacklist']['item'][0] += ["username\n" => 'EVIL-user', "password\n" => 'EVIL-pass'];
		$inc['pfblockernglistsv4']['config'][0]["srcint\n"] = 'EVIL-iface';

		$this->assertSame($this->merge(self::keyFixture(FALSE), $cur), $this->merge($inc, $cur));
	}

	// Group, feed and provider lists are positional: a named child would not round-trip as a list row.
	public function testNamedKeysAtListPositionsAreIgnored(): void
	{
		$positions = [
			['pfblockernglistsv4', ['config'], ['aliasname' => 'NAMED', 'action' => 'EVILVALUE']],
			['pfblockernglistsv4', ['config', 0, 'row'], ['format' => 'auto', 'url' => 'EVILVALUE']],
			['pfblockerngblacklist', ['item'], self::bitem('evilvalue')],
			['pfblockerngafrica', ['config'], ['action' => 'EVILVALUE']],
		];
		$cur  = self::keyFixture(TRUE);
		$base = $this->merge(self::keyFixture(FALSE), $cur);

		foreach ($positions as [$section, $path, $value]) {
			$inc = self::keyFixture(FALSE);
			self::setPath($inc, array_merge([$section], $path, ['named']), $value);

			$out = $this->merge($inc, $cur);
			$this->assertSame($base, $out, "{$section}/" . implode('/', $path) . ': a named list child must not change the result');
			$this->assertStringNotContainsString('EVILVALUE', serialize($out));
		}
	}

	// ---- row 3: G sections ------------------------------------------------------------------

	/** @return array<string,mixed> */
	private static function feed(string $alias, int $n, string $v = ''): array
	{
		return ['format' => 'auto', 'state' => 'Enabled', 'url' => "https://feeds.example/{$alias}/{$n}{$v}", 'header' => "Hdr{$alias}{$n}"];
	}

	/** @return array<string,mixed> */
	private static function grow(string $alias, string $v = '', array $locals = [], ?array $rows = NULL): array
	{
		return [
			'aliasname' => $alias,
			'action'    => "Deny_Inbound{$v}",
			'cron'      => "EveryDay{$v}",
			'row'       => $rows ?? [0 => self::feed($alias, 0, $v), 1 => self::feed($alias, 1, $v)],
		] + $locals;
	}

	/** @return array<string,string> */
	private static function glocals(string $alias): array
	{
		return self::locals($alias, ['srcint', 'agateway_in', 'agateway_out']);
	}

	/** @return array<string,string> the editor's defaults for a row created by sync */
	private static function gdefaults(string $section): array
	{
		return ['srcint' => '']
			+ ($section === 'pfblockerngdnsbl' ? [] : ['agateway_in' => 'default', 'agateway_out' => 'default']);
	}

	/** @param array<int|string,mixed> $rows @return array<string,mixed> */
	private static function gsec(array $rows): array
	{
		return ['config' => $rows];
	}

	#[DataProvider('groupSections')]
	public function testAddedRowGetsEditorLocalDefaultsNotSenderValues(string $section): void
	{
		$cur = [$section => self::gsec([0 => self::grow('Alpha', '', self::glocals('Alpha'))])];
		$inc = [$section => self::gsec([
			0 => self::grow('Alpha'),
			1 => self::grow('Beta', '', ['srcint' => 'SENDER-srcint-Beta', 'agateway_in' => 'SENDER-gw-Beta']),
		])];

		$out = $this->merge($inc, $cur);
		$this->assertSame([$section => self::gsec([
			0 => self::grow('Alpha', '', self::glocals('Alpha')),
			1 => self::grow('Beta', '', self::gdefaults($section)),
		])], $out);
		$this->assertStringNotContainsString('SENDER-', serialize($out));
	}

	/** @return array<string, array{0: ?string, 1: string, 2: ?string, 3: bool, 4?: string}> the receiver's script (NULL: no such feed), the sender's, the one after the merge, whether the sender's is reported ignored, the field (script_pre) */
	public static function scripts(): array
	{
		$shipped = 'ip_pre_pfB_ProjectHoneyPot.star';
		return [
			'a new feed takes the shipped script'                => [NULL, $shipped, $shipped, FALSE],
			'a feed without a script takes it'                   => ['', $shipped, $shipped, FALSE],
			'a feed that has it keeps it'                        => [$shipped, $shipped, $shipped, FALSE],
			'the administrator\'s own script stays'              => ['ip_pre_mine.star', $shipped, 'ip_pre_mine.star', TRUE],
			'another shipped script stays'                       => ['ip_pre_pfB_AWS_EU.star', $shipped, 'ip_pre_pfB_AWS_EU.star', TRUE],
			'a new feed does not take a script we do not ship'   => [NULL, 'ip_pre_mine.star', NULL, TRUE],
			'nor a path that ends in the name of one'            => [NULL, "../{$shipped}", NULL, TRUE],
			'nor one of the other type'                          => [NULL, 'dnsbl_pre_pfB_X.star', NULL, TRUE],
			'nor a path behind the reserved start of a name'     => [NULL, 'ip_pre_pfB_/../x.star', NULL, TRUE],
			'nor a pre-script as the post-script'                => [NULL, $shipped, NULL, TRUE, 'script_post'],
		];
	}

	/** Issue #5136: a script pfBlockerNG ships is on every install, so it fills an empty selection; nothing else of a feed's scripts syncs. */
	#[DataProvider('scripts')]
	public function testAShippedScriptFillsAnEmptySelectionAndNothingElseDoes(?string $current, string $incoming, ?string $expected, bool $ignored,
		string $field = 'script_pre'): void
	{
		$group = static fn (array $rows): array => ['pfblockernglistsv4' => self::gsec([0 => ['aliasname' => 'HoneyPot', 'action' => 'Deny_Inbound', 'row' => $rows]])];
		$row = ['header' => 'Pot', 'url' => 'https://pot.example/'];
		$cur = $group($current === NULL ? [] : [0 => $row + [$field => $current]]);
		$inc = $group([0 => $row + [$field => $incoming]]);

		$out = pfb_sync_policy_merge($inc, $cur, $skipped);

		$this->assertSame($expected, $out['pfblockernglistsv4']['config'][0]['row'][0][$field] ?? NULL);
		$this->assertSame($ignored ? ["installedpackages/pfblockernglistsv4/config/0/row/0/{$field}"] : [], $skipped);
		$this->assertSame($out, pfb_sync_policy_merge($inc, $out), 'a second merge changes nothing');
	}

	/** @return array<string, array{0: ?array<string, string>, 1: array<string, string>, 2: array<string, string>, 3: bool}> the receiver's cells (NULL: no such feed), the sender's, the ones after the merge, whether the sender's choice of the catalog's script is reported ignored */
	public static function catalogScripts(): array
	{
		$shipped = 'ip_pre_pfB_ProjectHoneyPot.star';
		$on = ['script_pre' => $shipped, 'catalog_script' => 'on'];
		$none = ['script_pre' => '', 'catalog_script' => ''];
		$mine = ['script_pre' => 'ip_pre_mine.star', 'catalog_script' => ''];
		return [
			'a new feed takes it'                                    => [NULL, $on, $on, FALSE],
			'a feed without a script takes it'                       => [$none, $on, $on, FALSE],
			'a feed with the same script takes it'                   => [['script_pre' => $shipped], $on, $on, FALSE],
			'a feed that has it keeps it'                            => [$on, $on, $on, FALSE],
			'the administrator\'s own script stays'                  => [$mine, $on, $mine, TRUE],
			'and stays on a feed that never had the choice'          => [['script_pre' => 'ip_pre_mine.star'], $on, ['script_pre' => 'ip_pre_mine.star'], TRUE],
			'the catalog\'s stays when only the saved name differs'  => [['script_pre' => 'ip_pre_pfB_Old.star', 'catalog_script' => 'on'], $on, ['script_pre' => 'ip_pre_pfB_Old.star', 'catalog_script' => 'on'], FALSE],
			'a sender that has a script of its own ends it'          => [$on, ['script_pre' => 'ip_pre_its.star', 'catalog_script' => ''], ['script_pre' => $shipped, 'catalog_script' => ''], FALSE],
		];
	}

	/** Issue #5692: the catalog's script, like one we ship, is chosen only where the receiver has no other script; the ID and the source are the sender's. */
	#[DataProvider('catalogScripts')]
	public function testTheCatalogsScriptIsChosenOnlyWhereTheReceiverHasNoOtherScript(?array $current, array $incoming, array $expected, bool $ignored): void
	{
		$group = static fn (array $rows): array => ['pfblockernglistsv4' => self::gsec([0 => ['aliasname' => 'HoneyPot', 'action' => 'Deny_Inbound', 'row' => $rows]])];
		$row = ['header' => 'Pot', 'url' => 'https://pot.example/'];
		$catalog = ['catalog_feed' => 'pot', 'catalog_source' => 'on'];
		$inc = $group([0 => $row + $catalog + $incoming]);

		$out = pfb_sync_policy_merge($inc, $group($current === NULL ? [] : [0 => $row + $current]), $skipped);

		$merged = $out['pfblockernglistsv4']['config'][0]['row'][0];
		ksort($merged);
		$want = $row + $catalog + $expected;
		ksort($want);
		$this->assertSame($want, $merged);
		$this->assertSame($ignored, in_array('installedpackages/pfblockernglistsv4/config/0/row/0/catalog_script', $skipped, TRUE));
		$this->assertSame($out, pfb_sync_policy_merge($inc, $out), 'a second merge changes nothing');
	}

	/** Issue #5976: a feed's own script follows it by its header when the sender moves, adds and removes feeds. */
	#[DataProvider('groupSections')]
	public function testAFeedKeepsItsOwnScriptWhereverTheSenderPutsIt(string $section): void
	{
		$mine = static fn (string $name): array => ['script_pre' => "ip_pre_{$name}.sh"];
		$cur = [$section => self::gsec([0 => self::grow('G', '', self::glocals('G'), [0 => self::feed('G', 0) + $mine('zero'), 1 => self::feed('G', 1) + $mine('one')])])];
		$inc = [$section => self::gsec([0 => self::grow('G', '', [], [0 => self::feed('G', 2), 1 => self::feed('G', 0, '-v2')])])];

		$this->assertSame([$section => self::gsec([0 => self::grow('G', '', self::glocals('G'), [0 => self::feed('G', 2), 1 => self::feed('G', 0, '-v2') + $mine('zero')])])],
			$this->merge($inc, $cur));
	}

	/** The store keeps rows that share a header (issue #5823): each has its own script, by its place among them. */
	public function testRowsThatShareAHeaderKeepEachTheirOwnScript(): void
	{
		$row = static fn (string $url, string $script): array => ['header' => 'X', 'url' => $url] + ($script === '' ? [] : ['script_pre' => $script]);
		$group = static fn (array $locals, array $rows): array => ['pfblockernglistsv4' => self::gsec([0 => self::grow('G', '', $locals, $rows)])];
		$mine = [$row('a', 'ip_pre_one.sh'), $row('b', ''), $row('c', 'ip_pre_three.sh')];

		$this->assertSame($group([], $mine), $this->merge($group([], [$row('a', ''), $row('b', ''), $row('c', '')]), $group([], $mine)));
	}

	/** Issue #5976: a sender, or a receiver, that still has the script on the group gives it to each feed. */
	public function testAScriptOfTheGroupIsMergedAsItsFeeds(): void
	{
		$shipped = 'ip_pre_pfB_ProjectHoneyPot.star';
		$rows = [0 => self::feed('G', 0), 1 => self::feed('G', 1)];
		$group = static fn (array $locals, array $rows): array => ['pfblockernglistsv4' => self::gsec([0 => self::grow('G', '', $locals, $rows)])];
		$with = static fn (string $script): array => array_map(static fn (array $row): array => $row + ['script_pre' => $script], $rows);

		$this->assertSame($group([], $with($shipped)), $this->merge($group(['script_pre' => $shipped], $rows), $group([], $rows)), 'the sender\'s');
		$this->assertSame($group([], $with('ip_pre_mine.sh')), $this->merge($group([], $rows), $group(['script_pre' => 'ip_pre_mine.sh'], $rows)), 'the receiver\'s');
	}

	#[DataProvider('groupSections')]
	public function testReorderFollowsIncomingOrderAndKeysEachRowKeepsItsOwnLocals(string $section): void
	{
		$cur = [$section => self::gsec([
			0 => self::grow('Alpha', '', self::glocals('Alpha')),
			1 => self::grow('Beta', '', self::glocals('Beta')),
		])];
		$inc = [$section => self::gsec([7 => self::grow('Beta'), 3 => self::grow('Alpha')])];

		$this->assertSame([$section => self::gsec([
			7 => self::grow('Beta', '', self::glocals('Beta')),
			3 => self::grow('Alpha', '', self::glocals('Alpha')),
		])], $this->merge($inc, $cur));
	}

	#[DataProvider('groupSections')]
	public function testMatchedRowPolicyUpdatedLocalsKept(string $section): void
	{
		$cur = [$section => self::gsec([
			0 => self::grow('Alpha', '', self::glocals('Alpha')),
			1 => self::grow('Beta', '', self::glocals('Beta')),
		])];
		$inc = [$section => self::gsec([0 => self::grow('Alpha', '-v2'), 1 => self::grow('Beta')])];

		$this->assertSame([$section => self::gsec([
			0 => self::grow('Alpha', '-v2', self::glocals('Alpha')),
			1 => self::grow('Beta', '', self::glocals('Beta')),
		])], $this->merge($inc, $cur));
	}

	#[DataProvider('groupSections')]
	public function testRenamedRowIsDeletePlusAddAndDoesNotInheritOldLocals(string $section): void
	{
		$cur = [$section => self::gsec([0 => self::grow('OldName', '', self::glocals('OldName'))])];
		$inc = [$section => self::gsec([0 => self::grow('NewName')])];

		$out = $this->merge($inc, $cur);
		$this->assertSame([$section => self::gsec([0 => self::grow('NewName', '', self::gdefaults($section))])], $out);
		$this->assertStringNotContainsString('LOCAL-SENTINEL-OldName', serialize($out));
	}

	#[DataProvider('groupSections')]
	public function testDeletedRowIsDroppedWithItsLocals(string $section): void
	{
		$cur = [$section => self::gsec([
			0 => self::grow('Alpha', '', self::glocals('Alpha')),
			1 => self::grow('Beta', '', self::glocals('Beta')),
			2 => self::grow('Gamma', '', self::glocals('Gamma')),
		])];
		$inc = [$section => self::gsec([0 => self::grow('Alpha'), 2 => self::grow('Gamma')])];

		$out = $this->merge($inc, $cur);
		$this->assertSame([$section => self::gsec([
			0 => self::grow('Alpha', '', self::glocals('Alpha')),
			2 => self::grow('Gamma', '', self::glocals('Gamma')),
		])], $out);
		$this->assertStringNotContainsString('LOCAL-SENTINEL-Beta', serialize($out));
	}

	#[DataProvider('groupSections')]
	public function testDeleteAllRowsViaMissingEmptySectionAndEmptyConfig(string $section): void
	{
		$cur = [$section => self::gsec([
			0 => self::grow('Alpha', '', self::glocals('Alpha')),
			1 => self::grow('Beta', '', self::glocals('Beta')),
		])];

		$this->assertSame([$section => []], $this->merge([], $cur), 'missing incoming section');
		$this->assertSame([$section => []], $this->merge([$section => []], $cur), 'empty incoming section');
		$this->assertSame([$section => ['config' => []]], $this->merge([$section => ['config' => []]], $cur), 'empty incoming config');
	}

	#[DataProvider('groupSections')]
	public function testEmptyIncomingGroupRowsAreIgnoredAndEmptyReceiverRowsTolerated(string $section): void
	{
		$cur = [$section => self::gsec([0 => self::grow('Alpha', '', self::glocals('Alpha'))])];
		$inc = [$section => self::gsec([0 => '', 1 => [], 2 => self::grow('Alpha')])];
		$exp = [$section => self::gsec([2 => self::grow('Alpha', '', self::glocals('Alpha'))])];

		$this->assertSame($exp, $this->merge($inc, $cur));

		$curWithEmpty = [$section => self::gsec([0 => '', 1 => [], 2 => self::grow('Alpha', '', self::glocals('Alpha'))])];
		$this->assertSame($exp, $this->merge($inc, $curWithEmpty));
	}

	#[DataProvider('groupSections')]
	public function testFeedRowListIsReplacedByTheIncomingList(string $section): void
	{
		$f   = static fn (int $n, string $v = ''): array => self::feed('Alpha', $n, $v);
		$cur = static fn (array $rows): array => [$section => self::gsec([0 => self::grow('Alpha', '', self::glocals('Alpha'), $rows)])];

		// feed removed (the middle one) and updated
		$this->assertSame(
			$cur([0 => $f(0), 2 => $f(2, '-v2')]),
			$this->merge($cur([0 => $f(0), 2 => $f(2, '-v2')]), $cur([0 => $f(0), 1 => $f(1), 2 => $f(2)]))
		);
		// feed added
		$this->assertSame(
			$cur([0 => $f(0), 1 => $f(1), 2 => $f(2), 3 => $f(3)]),
			$this->merge($cur([0 => $f(0), 1 => $f(1), 2 => $f(2), 3 => $f(3)]), $cur([0 => $f(0)]))
		);
		// all feeds removed: the incoming empty list stays an empty list
		$this->assertSame($cur([]), $this->merge($cur([]), $cur([0 => $f(0), 1 => $f(1)])));
	}

	/** Issue #4983: a feed's request headers, such as a Bearer token's, are a list in its row. The receiver takes the sender's whole list. */
	#[DataProvider('groupSections')]
	public function testAFeedsRequestHeadersFollowTheSender(string $section): void
	{
		$bearer = ['name' => 'Authorization', 'value' => 'Bearer {token}'];
		$headers = static fn(array ...$items): array => [['headers' => ['item' => $items], 'credential' => 'paid'] + self::feed('a', 0)];
		$merge = fn(array $in, array $cur): array => $this->merge([$section => self::gsec([self::grow('a', '', [], $in)])],
			[$section => self::gsec([self::grow('a', '', [], $cur)])])[$section]['config'][0]['row'];

		$this->assertEquals($headers($bearer), $merge($headers($bearer), [self::feed('a', 0)]), 'headers new to the receiver');
		$this->assertEquals($headers($bearer), $merge($headers($bearer), $headers(['name' => 'X-Old', 'value' => '1'], ['name' => 'X-Older', 'value' => '2'])),
			'a list the sender shortened');
		$this->assertEquals([self::feed('a', 0)], $merge([self::feed('a', 0)], $headers($bearer)), 'headers the sender removed');
		$zero = ['name' => 'X-Zero', 'value' => '0'];
		$this->assertSame($headers(['name' => 'X-Empty', 'value' => ''], $zero)[0]['headers'], $merge($headers(['name' => 'X-Empty', 'value' => []], $zero), [])[0]['headers'],
			'an empty value, sent as an empty array, is stored as text');
	}

	#[DataProvider('groupSections')]
	public function testEmptyFeedHeaderPassesAndEmptyFeedRowsAreCopiedAsEmptyString(string $section): void
	{
		$feed0 = ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feeds.example/Beta/0', 'header' => ''];
		$feed1 = ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feeds.example/Beta/1', 'header' => []];
		$inc   = [$section => self::gsec([0 => self::grow('Beta', '', [], [0 => $feed0, 1 => $feed1, 2 => '', 3 => []])])];

		$this->assertSame([$section => self::gsec([0 => self::grow('Beta', '', self::gdefaults($section), [
			0 => $feed0,
			1 => ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feeds.example/Beta/1', 'header' => ''],
			2 => '',
			3 => '',
		])])], $this->merge($inc, []));
	}

	// ---- row 4: M config/0 maps -------------------------------------------------------------

	#[DataProvider('mapSections')]
	public function testMapLocalGatewaysKeptWhenIncomingConfigLacksThemOrIsMissing(string $section): void
	{
		$cur = [$section => ['config' => [0 => [
			'agateway_in' => 'LOCAL-GW-IN', 'aliasname' => 'Region', 'action' => 'old', 'agateway_out' => 'LOCAL-GW-OUT',
		]]]];
		$gwOnly = [$section => ['config' => [0 => ['agateway_in' => 'LOCAL-GW-IN', 'agateway_out' => 'LOCAL-GW-OUT']]]];

		$this->assertSame(
			[$section => ['config' => [0 => [
				'agateway_in' => 'LOCAL-GW-IN', 'aliasname' => 'Region', 'action' => 'new', 'agateway_out' => 'LOCAL-GW-OUT',
			]]]],
			$this->merge([$section => ['config' => [0 => ['aliasname' => 'Region', 'action' => 'new']]]], $cur),
			'incoming config/0 without gateways'
		);
		$this->assertSame($gwOnly, $this->merge([$section => ['config' => []]], $cur), 'incoming empty config');
		$this->assertSame($gwOnly, $this->merge([$section => []], $cur), 'incoming empty section');
		$this->assertSame($gwOnly, $this->merge([], $cur), 'incoming section missing');
	}

	#[DataProvider('mapSections')]
	public function testMapFeedRowListReplacedAndInjectedGatewaysIgnored(string $section): void
	{
		$f   = static fn (int $n, string $v = ''): array => self::feed('Region', $n, $v);
		$cur = [$section => ['config' => [0 => [
			'agateway_in' => 'LOCAL-GW-IN', 'aliasname' => 'Region', 'row' => [0 => $f(0), 1 => $f(1)],
		]]]];
		$inc = [$section => ['config' => [0 => [
			'aliasname' => 'Region', 'agateway_in' => 'EVIL_GW', 'agateway_out' => 'EVIL_GW_OUT', 'row' => [0 => $f(0, '-v2')],
		]]]];

		$out = $this->merge($inc, $cur);
		$this->assertSame([$section => ['config' => [0 => [
			'agateway_in' => 'LOCAL-GW-IN', 'aliasname' => 'Region', 'row' => [0 => $f(0, '-v2')],
		]]]], $out);
		$this->assertStringNotContainsString('EVIL', serialize($out));
	}

	// ---- row 5: F global --------------------------------------------------------------------

	public function testGlobalFeedKeysArePolicyEverythingElseIsLocalAndNeverCreated(): void
	{
		$cur = ['pfblockerngglobal' => [
			'alertrefresh' => 'LOCAL-SENTINEL-alert', 'feed_foo' => 'old', 'widget-pfblockerng' => 'LOCAL-SENTINEL-widget',
			'feed_alt_foo' => 'old-alt', 'pfbextdns' => 'LOCAL-SENTINEL-ext', 'feed_gone' => 'old-gone',
		]];
		$inc = ['pfblockerngglobal' => [
			'feed_foo' => 'NEW-Foo', 'alertrefresh' => 'EVIL-alert', 'feed_alt_foo' => 'NEW-alt-Foo',
			'feed_add' => 'NEW-Add', 'feed_alt_add' => 'NEW-alt-Add', 'widget-x' => 'EVIL-widget-x',
			'zz_new' => 'EVIL-new', 'pfbextdns' => 'EVIL-ext',
		]];

		$out = $this->merge($inc, $cur);
		$this->assertSame(['pfblockerngglobal' => [
			'alertrefresh' => 'LOCAL-SENTINEL-alert', 'feed_foo' => 'NEW-Foo', 'widget-pfblockerng' => 'LOCAL-SENTINEL-widget',
			'feed_alt_foo' => 'NEW-alt-Foo', 'pfbextdns' => 'LOCAL-SENTINEL-ext',
			'feed_add' => 'NEW-Add', 'feed_alt_add' => 'NEW-alt-Add',
		]], $out);
		$this->assertStringNotContainsString('EVIL', serialize($out));
	}

	// ---- row 6: B blacklist -----------------------------------------------------------------

	/** @return array<string,string> */
	private static function bitem(string $xml, string $v = '', array $creds = []): array
	{
		return ['title' => "Title {$xml}{$v}", 'xml' => $xml, 'feed' => "Feed{$v}", 'size' => '1', 'selected' => 'on'] + $creds;
	}

	/** @return array<string,string> */
	private static function secrets(string $tag): array
	{
		return ['username' => "SECRET-user-{$tag}", 'password' => "SECRET-pass-{$tag}"];
	}

	/** @return array<string,mixed> receiver blacklist: two providers holding credentials */
	private static function blCurrent(): array
	{
		return ['pfblockerngblacklist' => [
			'blacklist_enable' => 'on',
			'item' => [
				0 => self::bitem('shallalist', '', self::secrets('shalla')),
				1 => self::bitem('ut1', '', self::secrets('ut1')),
			],
		]];
	}

	public function testBlacklistFlatKeysAreDenyListPolicy(): void
	{
		$cur = ['pfblockerngblacklist' => ['blacklist_enable' => 'old', 'blacklist_freq' => 'old', 'item' => [0 => self::bitem('shallalist', '', self::secrets('shalla'))]]];
		$inc = ['pfblockerngblacklist' => ['blacklist_freq' => self::NEW1, 'blacklist_lang' => self::NEW2, 'item' => [0 => self::bitem('shallalist')]]];

		$this->assertSame(['pfblockerngblacklist' => [
			'blacklist_freq' => ' lead/trail space ', 'item' => [0 => self::bitem('shallalist', '', self::secrets('shalla'))],
			'blacklist_lang' => '007',
		]], $this->merge($inc, $cur));
	}

	public function testBlacklistReorderKeepsEachProvidersCredentials(): void
	{
		$inc = ['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
			5 => self::bitem('ut1'), 2 => self::bitem('shallalist'),
		]]];

		$this->assertSame(['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
			5 => self::bitem('ut1', '', self::secrets('ut1')),
			2 => self::bitem('shallalist', '', self::secrets('shalla')),
		]]], $this->merge($inc, self::blCurrent()));
	}

	public function testBlacklistUpdateKeepsCredentialsAndIgnoresInjectedOnes(): void
	{
		$inc = ['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
			0 => self::bitem('shallalist', '-v2', ['username' => 'EVIL-user', 'password' => 'EVIL-pass']),
			1 => self::bitem('ut1'),
		]]];

		$out = $this->merge($inc, self::blCurrent());
		$this->assertSame(['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
			0 => self::bitem('shallalist', '-v2', self::secrets('shalla')),
			1 => self::bitem('ut1', '', self::secrets('ut1')),
		]]], $out);
		$this->assertStringNotContainsString('EVIL', serialize($out));
	}

	public function testBlacklistNewProviderGetsEmptyCredentialsNotTheSenders(): void
	{
		$inc = ['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
			0 => self::bitem('shallalist'),
			1 => self::bitem('ut1'),
			2 => self::bitem('a_b-c', '', ['username' => 'SENDER-user', 'password' => 'SENDER-pass']),
		]]];

		$out = $this->merge($inc, self::blCurrent());
		$this->assertSame(['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
			0 => self::bitem('shallalist', '', self::secrets('shalla')),
			1 => self::bitem('ut1', '', self::secrets('ut1')),
			2 => self::bitem('a_b-c', '', ['username' => '', 'password' => '']),
		]]], $out);
		$this->assertStringNotContainsString('SENDER-', serialize($out));
	}

	public function testBlacklistRemovedProviderCredentialsAreGone(): void
	{
		$inc = ['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [0 => self::bitem('ut1')]]];

		$out = $this->merge($inc, self::blCurrent());
		$this->assertSame(['pfblockerngblacklist' => ['blacklist_enable' => 'on', 'item' => [
			0 => self::bitem('ut1', '', self::secrets('ut1')),
		]]], $out);
		$this->assertStringNotContainsString('SECRET-user-shalla', serialize($out));
		$this->assertStringNotContainsString('SECRET-pass-shalla', serialize($out));

		foreach ([[], ['pfblockerngblacklist' => []], ['pfblockerngblacklist' => ['item' => []]]] as $emptyInc) {
			$serialized = serialize($this->merge($emptyInc, self::blCurrent()));
			$this->assertStringNotContainsString('SECRET-', $serialized, 'no provider left on the sender');
		}
	}

	// ---- rows 7-9: whole-input behaviour ----------------------------------------------------

	/** @return array<string,mixed> */
	private static function fullSnapshot(bool $incoming): array
	{
		$out = [];
		foreach (pfblockerng_sync_sections(TRUE) as $section) {
			$out[$section] = self::place(
				$section,
				$incoming ? self::incMap($section) : self::curMap($section),
				!$incoming
			);
			if (self::kind($section) === 'G') {
				$out[$section]['config'][1] = $incoming
					? self::grow('Delta')
					: self::grow('Echo', '', self::glocals('Echo'));
			}
			if ($section === 'pfblockerngblacklist') {
				$out[$section]['item'] = $incoming
					? [0 => self::bitem('shallalist'), 1 => self::bitem('new-list')]
					: [0 => self::bitem('ut1', '', self::secrets('ut1')), 1 => self::bitem('shallalist', '-old', self::secrets('shalla'))];
			}
		}
		return $out;
	}

	public function testMergeIsIdempotent(): void
	{
		$inc = self::fullSnapshot(TRUE);
		$cur = self::fullSnapshot(FALSE);

		$once  = $this->merge($inc, $cur);
		$twice = $this->merge($inc, $once);
		$this->assertNotSame($cur, $once, 'vacuity guard: the merge changes the receiver');
		$this->assertSame($once, $twice);
		$this->assertSame(pfblockerng_sync_sections(TRUE), array_keys($once));
	}

	#[DataProvider('allSections')]
	public function testReceiverAlreadyEqualToIncomingIsReturnedUnchangedWithoutReordering(string $section): void
	{
		$once = $this->merge(
			[$section => self::place($section, self::incMap($section))],
			[$section => self::place($section, self::curMap($section), TRUE)]
		);
		$reversedInc = [$section => self::place($section, array_reverse(self::incMap($section), TRUE))];

		$this->assertSame($once, $this->merge($reversedInc, $once));
	}

	public function testOutputHoldsOnlyTheNineteenSectionsInSyncOrder(): void
	{
		$inc = [
			'status'                   => 'ok',
			'pfblockerngsafesearch'    => ['safesearch_enable' => 'on'],
			'pfblockerngsync'          => ['config' => [0 => ['syncscope' => 'EVIL-scope']]],
			'pfblockerngbogus'         => ['config' => [0 => ['x' => 'EVIL-bogus']]],
			'removed_aliases'          => ['Alpha'],
		];
		$cur = [
			'pfblockerngglobal' => ['alertrefresh' => 'LOCAL-SENTINEL-alert'],
			'pfblockerngsync'   => ['config' => [0 => ['syncscope' => 'LOCAL-SENTINEL-scope']]],
			'pfblockerngbogus'  => ['config' => [0 => ['x' => 'LOCAL-SENTINEL-bogus']]],
		];

		$this->assertSame([
			'pfblockerngglobal'     => ['alertrefresh' => 'LOCAL-SENTINEL-alert'],
			'pfblockerngsafesearch' => ['safesearch_enable' => 'on'],
		], $this->merge($inc, $cur));
	}

	public function testSectionOnNeitherSideIsAbsentAndEmptyReceiverSectionCountsAsPresent(): void
	{
		$this->assertSame([], $this->merge([], []));

		$out = $this->merge([], ['pfblockerngglobal' => [], 'pfblockerngsafesearch' => '']);
		$this->assertSame(['pfblockerngglobal' => [], 'pfblockerngsafesearch' => ''], $out, 'a stored empty section keeps its stored form');

		$this->assertSame(
			['pfblockerngglobal' => ['feed_foo' => 'on']],
			$this->merge(['pfblockerngglobal' => ['feed_foo' => 'on']], ['pfblockerngglobal' => ''])
		);
	}

	// A settings section is an allowlist over config/0 only: a later config/N is never policy.
	public function testSettingsConfigPositionOtherThanZeroIsIgnored(): void
	{
		$cur = ['pfblockerng' => ['config' => [0 => ['pfb_keep' => 'old']]]];
		$inc = ['pfblockerng' => ['config' => [0 => ['pfb_keep' => 'on'], 1 => ['pfb_keep' => 'EVIL-second', 'pfb_agg_types' => 'EVIL-agg']]]];

		$out = $this->merge($inc, $cur);
		$this->assertSame(['pfblockerng' => ['config' => [0 => ['pfb_keep' => 'on']]]], $out);
		$this->assertStringNotContainsString('EVIL', serialize($out));
	}

	// The editor caps IPv4/IPv6 aliasnames at 24 characters (pfB_ + name + _v? must fit pf's 31), DNSBL has no cap.
	public function testAliasnameLengthCapAppliesToIpGroupsOnly(): void
	{
		$ip   = str_repeat('a', 24);
		$dns  = str_repeat('b', 40);
		$inc  = [
			'pfblockernglistsv4' => self::gsec([0 => ['aliasname' => $ip]]),
			'pfblockernglistsv6' => self::gsec([0 => ['aliasname' => $ip]]),
			'pfblockerngdnsbl'   => self::gsec([0 => ['aliasname' => $dns]]),
		];

		$out = $this->merge($inc, []);
		$this->assertSame($ip, $out['pfblockernglistsv4']['config'][0]['aliasname']);
		$this->assertSame($ip, $out['pfblockernglistsv6']['config'][0]['aliasname']);
		$this->assertSame($dns, $out['pfblockerngdnsbl']['config'][0]['aliasname']);
	}

	// The legacy `infolists` tag is deleted by the category editor: row-local, so neither side's subtree travels.
	public function testLegacyInfolistsSubtreeIsRowLocalIgnoredFromSenderKeptOnReceiver(): void
	{
		$legacy = ['row' => [0 => ['EVIL-legacy' => 'EVIL-value']]];
		foreach (['pfblockernglistsv4', 'pfblockerngafrica'] as $section) {
			$row = static fn (array $extra): array => ['aliasname' => 'GRP', 'action' => 'Deny_Inbound'] + $extra;

			$kept = $this->merge(
				[$section => self::gsec([0 => $row(['infolists' => $legacy])])],
				[$section => self::gsec([0 => $row(['infolists' => 'LOCAL-SENTINEL-infolists'])])]
			);
			$this->assertSame([$section => self::gsec([0 => $row(['infolists' => 'LOCAL-SENTINEL-infolists'])])], $kept, $section);

			$absent = $this->merge([$section => self::gsec([0 => $row(['infolists' => $legacy])])], [$section => self::gsec([0 => $row([])])]);
			$this->assertSame([$section => self::gsec([0 => $row([])])], $absent, $section);
			$this->assertStringNotContainsString('EVIL', serialize([$kept, $absent]));
		}
	}

	public function testInputsAreNotModified(): void
	{
		$inc  = self::fullSnapshot(TRUE);
		$cur  = self::fullSnapshot(FALSE);
		$inc0 = unserialize(serialize($inc));
		$cur0 = unserialize(serialize($cur));

		$this->merge($inc, $cur);
		$this->assertSame($inc0, $inc);
		$this->assertSame($cur0, $cur);
	}
}
