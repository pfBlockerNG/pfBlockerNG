<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Advanced rule arguments of an IP list or GeoIP group never read an unset key.
 *
 * The update pass hands $pfbarr's advanced keys (agateway, aaddrnot, aaddr,
 * aports, aproto and anot, each _in and _out) to pfb_firewall_rule() for every
 * IP list and GeoIP group. pfb_determine_list_detail() sets them only when the
 * list's config row exists, and once set aaddr / aports only for an alias that
 * held an entry, so each of the list shapes below raised `Undefined array key` warnings at the two
 * call sites. The function also read `aaddrnot_in` itself, warning on every call
 * without a row (the scheduled download passes no config path at all).
 *
 * pfb_list_rule_args() turns $pfbarr into the twelve arguments ('' for a key the
 * list did not set; that keeps the absent-key shape other tests pin). Each shape
 * is checked two ways:
 *   - no warning naming one of the twelve keys while the function runs and the
 *     arguments are built (rows carry every Advanced field, as the IP list page
 *     saves them; a row missing those config fields warns on the config read
 *     itself, a separate class left out of scope here);
 *   - the firewall rules built from those arguments are identical to the rules
 *     built from what the old call sites passed (NULL for every unset key), for a
 *     Deny and a Permit list in both directions: the fix removes the warnings only.
 * A source check pins that both pfb_firewall_rule() call sites in the update pass
 * use the helper, and that every other read of one of the twelve keys in the
 * package is guarded (`?? ''`, or inside isset() / empty()); a write (`=`, not `==`
 * or a `=>` array key) is not a read.
 * That scan sees a literal single-quoted key on `$pfbarr` in pfblockerng.inc and
 * pfblockerng_apply.inc only: a double-quoted or computed key (`'aaddr' . $dir`, the
 * form the writers in pfb_determine_list_detail() use), a `$GLOBALS['pfbarr']` read,
 * or a read in another file is not seen. None of those reads exists today.
 *
 * The shapes above name two aliases at most, so they cannot pin the argument order.
 * A list whose twelve keys all carry their own value pins that order: the helper
 * must return them in pfb_firewall_rule() parameter order (read from its signature;
 * $adest_in takes aaddr_in and $asrc_out takes aaddr_out), and the rules built must
 * match the old call-site order. The four on/off keys (aaddrnot and anot,
 * in and out) can only be 'on' or '', so each row turns exactly one of them on.
 */
#[CoversFunction('pfb_determine_list_detail')]
#[CoversFunction('pfb_list_rule_args')]
final class ListDetailAdvancedKeysTest extends TestCase
{
	private const KEYS = ['agateway_in', 'agateway_out', 'aaddrnot_in', 'aaddr_in', 'aports_in', 'aproto_in', 'anot_in',
	                      'aaddrnot_out', 'aaddr_out', 'aports_out', 'aproto_out', 'anot_out'];

	private const BUCKETS = ['deny_outbound', 'deny_inbound', 'permit_outbound', 'permit_inbound',
	                         'match_outbound', 'match_inbound', 'deny_self', 'permit_self', 'match_self'];

	/** @var array<string, array{bool, mixed}> */
	private array $saved = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'pfbarr', 'config'] as $g) {
			$this->saved[$g] = [array_key_exists($g, $GLOBALS), $GLOBALS[$g] ?? NULL];
		}
		$GLOBALS['pfb'] = array_merge(array_fill_keys(self::BUCKETS, []), [
			'denydir' => '/nonexistent/deny', 'permitdir' => '/nonexistent/permit', 'matchdir' => '/nonexistent/match',
			'nativedir' => '/nonexistent/native', 'origdir' => '/nonexistent/orig', 'reuse' => '',
			'base_rule' => ['ipprotocol' => 'inet'],
			'base_rule_float' => ['quick' => 'yes', 'floating' => 'yes', 'ipprotocol' => 'inet'],
			'deny_action_inbound' => 'block', 'deny_action_outbound' => 'reject',
			'float' => PfbToggle::Off, 'fw_self' => PfbToggle::Off, 'suffix' => ' Auto Rule', 'global_log' => PfbToggle::Off,
		]);
		$GLOBALS['config'] = ['aliases' => ['alias' => [
			['name' => 'EmptyAlias', 'type' => 'host', 'address' => ''],
			['name' => 'EmptyPorts', 'type' => 'port', 'address' => ''],
			['name' => 'AddrIn', 'type' => 'host', 'address' => '192.0.2.1'],
			['name' => 'AddrOut', 'type' => 'host', 'address' => '192.0.2.2'],
			['name' => 'PortsIn', 'type' => 'port', 'address' => '25'],
			['name' => 'PortsOut', 'type' => 'port', 'address' => '587'],
		]]];
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $g => [$had, $value]) {
			if ($had) {
				$GLOBALS[$g] = $value;
			} else {
				unset($GLOBALS[$g]);
			}
		}
	}

	/**
	 * The list shapes that leave, or once left, advanced keys unset: [config row or NULL, confconfig, key].
	 *
	 * @return array<string, array{?array<string, string>, string, string}>
	 */
	public static function shapeProvider(): array
	{
		// Every Advanced field as the IP list page saves it, all off.
		$saved_off = [
			'autoproto_in' => '', 'autoproto_out' => '', 'agateway_in' => 'default', 'agateway_out' => 'default',
			'autonot_in' => '', 'autonot_out' => '', 'autoaddrnot_in' => '', 'autoaddrnot_out' => '',
			'autoaddr_in' => '', 'autoaddr_out' => '', 'autoports_in' => '', 'autoports_out' => '',
		];
		$auto_missing = ['autoaddr_out' => 'on', 'aliasaddr_out' => 'NoSuchAlias', 'autoports_in' => 'on', 'aliasports_in' => 'NoSuchPorts'] + $saved_off;
		$auto_empty   = ['autoaddr_in' => 'on', 'aliasaddr_in' => 'EmptyAlias', 'autoports_out' => 'on', 'aliasports_out' => 'EmptyAlias'] + $saved_off;
		return [
			'scheduled download: no config path' => [NULL, '', ''],
			'config row index absent' => [NULL, 'pfblockernglistsv4', '5'],
			'row with the Advanced fields saved off' => [$saved_off, 'pfblockernglistsv4', '0'],
			'auto destination / port on, alias missing' => [$auto_missing, 'pfblockernglistsv4', '0'],
			'auto destination / port on, alias empty' => [$auto_empty, 'pfblockernglistsv4', '0'],
		];
	}

	/**
	 * A list row whose twelve Advanced keys each carry their own value, with exactly
	 * one of the four on/off keys on: [the on/off key turned on].
	 *
	 * @return array<string, array{string}>
	 */
	public static function distinctProvider(): array
	{
		return [
			'aaddrnot_in on' => ['autoaddrnot_in'],
			'aaddrnot_out on' => ['autoaddrnot_out'],
			'anot_in on' => ['autonot_in'],
			'anot_out on' => ['autonot_out'],
		];
	}

	/** The rule buckets with each rule's `created` stamp (a wall-clock second) removed. */
	private static function withoutCreated(array $buckets): array
	{
		foreach ($buckets as $bucket => $rules) {
			foreach ($rules as $i => $rule) {
				unset($buckets[$bucket][$i]['created']);
			}
		}
		return $buckets;
	}

	/**
	 * The literal `$pfbarr['<one of the twelve>']` reads in $src that are not guarded:
	 * a read followed by `??`, inside isset( / empty(, or a write (`=`, not `==` or `=>`) is fine.
	 *
	 * @return list<array{int, string}> [line number, key]
	 */
	private static function unguardedReads(string $src): array
	{
		$keys = implode('|', self::KEYS);
		$found = [];
		foreach (preg_split('/\R/', $src) as $n => $line) {
			preg_match_all("/\\\$pfbarr\\['({$keys})'\\]/", $line, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
			foreach ($m as $hit) {
				$before = substr($line, 0, $hit[0][1]);
				$after = substr($line, $hit[0][1] + strlen($hit[0][0]));
				if (preg_match('/^\s*(\?\?|=(?![=>]))/', $after) || preg_match('/\b(isset|empty)\s*\(\s*$/', $before)) {
					continue;
				}
				$found[] = [$n + 1, $hit[1][0]];
			}
		}
		return $found;
	}

	/**
	 * Lines the guard scan must flag, and must not: [line, expected unguarded keys].
	 *
	 * @return array<string, array{string, list<string>}>
	 */
	public static function scanProvider(): array
	{
		return [
			'the old download-loop read' => ["if (\$pfbarr['aaddrnot_in'] == 'on' || \$pfbarr['aaddrnot_out'] == 'on') {", ['aaddrnot_in', 'aaddrnot_out']],
			'a bare read' => ["\$x = \$pfbarr['aaddr_in'];", ['aaddr_in']],
			'a read used as an array key' => ["\$x = [\$pfbarr['aaddr_in'] => 1];", ['aaddr_in']],
			'a read in a loose comparison' => ["if (\$pfbarr['anot_out'] == 'on') {", ['anot_out']],
			'a ?? read' => ["if ((\$pfbarr['aaddrnot_in'] ?? '') === 'on') {", []],
			'an isset() guard' => ["if (isset(\$pfbarr['aaddr_in'])) {", []],
			'an empty() guard' => ["if (!empty(\$pfbarr['aports_out'])) {", []],
			'a write' => ["\$pfbarr['aaddr_in'] = '';", []],
		];
	}

	/** Run $fn, returning the E_WARNING / E_NOTICE messages it raised. */
	private static function warnings(callable $fn): array
	{
		$seen = [];
		set_error_handler(static function (int $no, string $msg) use (&$seen): bool {
			$seen[] = $msg;
			return TRUE;
		}, E_WARNING | E_NOTICE);
		try {
			$fn();
		} finally {
			restore_error_handler();
		}
		return $seen;
	}

	private function seedRow(?array $row): void
	{
		if ($row !== NULL) {
			$GLOBALS['config']['installedpackages']['pfblockernglistsv4']['config'][0] = $row + ['aliasname' => 'unit', 'action' => 'Deny_Both'];
		}
	}

	/**
	 * Scenario — no warning for any shape, and every advanced key is present.
	 *
	 * Given: a list of the given shape.
	 * When:  pfb_determine_list_detail() runs and pfb_list_rule_args() builds the arguments.
	 * Then:  no warning names one of the twelve keys, and twelve arguments come back.
	 */
	#[DataProvider('shapeProvider')]
	public function test_rule_arguments_build_without_an_unset_key_warning(?array $row, string $confconfig, string $key): void
	{
		$this->seedRow($row);

		$args = NULL;
		$warnings = self::warnings(static function () use ($confconfig, $key, &$args): void {
			pfb_determine_list_detail('Deny_Both', '', $confconfig, $key);
			$args = pfb_list_rule_args($GLOBALS['pfbarr']);
		});

		$names = implode('|', self::KEYS);
		$this->assertSame([], preg_grep("/\"({$names})\"/", $warnings), 'no warning names an Advanced rule key');
		$this->assertIsArray($args);
		$this->assertCount(12, $args);
	}

	/**
	 * Scenario — the rules built are unchanged.
	 *
	 * Given: a Deny_Both and a Permit_Both list of the given shape.
	 * When:  pfb_firewall_rule() builds the rules from pfb_list_rule_args(), and again
	 *        from what the old call sites passed (NULL wherever a key was unset).
	 * Then:  both builds are identical, in every rule bucket.
	 */
	#[DataProvider('shapeProvider')]
	public function test_generated_rules_are_unchanged(?array $row, string $confconfig, string $key): void
	{
		$this->seedRow($row);
		$buckets = array_fill_keys(self::BUCKETS, []);

		foreach (['Deny_Both', 'Permit_Both'] as $action) {
			self::warnings(static fn () => pfb_determine_list_detail($action, '', $confconfig, $key));
			$now = pfb_list_rule_args($GLOBALS['pfbarr']);
			$old = [];
			foreach (self::KEYS as $k) {
				$old[] = $GLOBALS['pfbarr'][$k] ?? NULL;
			}

			$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], $buckets);
			pfb_firewall_rule($action, 'pfB_unit_v4', '_v4', 'enabled', ...$now);
			$built_now = array_intersect_key($GLOBALS['pfb'], $buckets);

			$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], $buckets);
			pfb_firewall_rule($action, 'pfB_unit_v4', '_v4', 'enabled', ...$old);
			$built_old = array_intersect_key($GLOBALS['pfb'], $buckets);

			$this->assertNotSame([], array_filter($built_now), "{$action}: a rule was built");
			$this->assertSame(self::withoutCreated($built_old), self::withoutCreated($built_now), "{$action}: the rule changed");
		}
	}

	/**
	 * Scenario — both update-pass call sites build their arguments with the helper.
	 *
	 * Given: pfblockerng_apply.inc.
	 * When:  its pfb_firewall_rule() calls are read.
	 * Then:  there are two (GeoIP groups, IP lists), each passing pfb_list_rule_args($pfbarr),
	 *        and no call reads a $pfbarr key directly.
	 */
	public function test_update_pass_call_sites_use_the_helper(): void
	{
		$src = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		preg_match_all('/^\s*pfb_firewall_rule\((.*?)\);/ms', $src, $m);

		$this->assertCount(2, $m[1], 'two pfb_firewall_rule() call sites');
		foreach ($m[1] as $args) {
			$this->assertStringContainsString('...pfb_list_rule_args($pfbarr)', $args);
			$this->assertStringNotContainsString("\$pfbarr['", $args);
		}
	}

	/**
	 * Scenario — a key the list did not set is passed as ''.
	 *
	 * Given: a list with no config row (the scheduled download, and a missing row index).
	 * When:  pfb_list_rule_args() builds the arguments.
	 * Then:  all twelve are '' (not NULL).
	 */
	public function test_an_unset_key_is_passed_as_an_empty_string(): void
	{
		foreach ([['', ''], ['pfblockernglistsv4', '5']] as [$confconfig, $key]) {
			self::warnings(static fn () => pfb_determine_list_detail('Deny_Both', '', $confconfig, $key));
			$this->assertSame(array_fill(0, 12, ''), pfb_list_rule_args($GLOBALS['pfbarr']), "no row: {$confconfig}/{$key}");
		}
	}

	/**
	 * Scenario — each Advanced key lands in its own rule argument.
	 *
	 * Given: a list whose gateways, protocols, auto addresses and auto ports differ
	 *        in and out, with one on/off key turned on.
	 * When:  pfb_list_rule_args() builds the arguments, and the rules are built.
	 * Then:  the arguments are in pfb_firewall_rule() parameter order, and the rules
	 *        match those built by the old call-site order, for a Deny and a Permit list.
	 */
	#[DataProvider('distinctProvider')]
	public function test_each_advanced_key_lands_in_its_rule_argument(string $on): void
	{
		$row = [
			'agateway_in' => 'GW_IN', 'agateway_out' => 'GW_OUT', 'autoproto_in' => 'tcp', 'autoproto_out' => 'udp',
			'autoaddr_in' => 'on', 'aliasaddr_in' => 'AddrIn', 'autoaddr_out' => 'on', 'aliasaddr_out' => 'AddrOut',
			'autoports_in' => 'on', 'aliasports_in' => 'PortsIn', 'autoports_out' => 'on', 'aliasports_out' => 'PortsOut',
			'autoaddrnot_in' => '', 'autoaddrnot_out' => '', 'autonot_in' => '', 'autonot_out' => '',
		];
		$row[$on] = 'on';
		$this->seedRow($row);
		$flag = static fn (string $field): string => $field === $on ? 'on' : '';
		$buckets = array_fill_keys(self::BUCKETS, []);

		// The value each pfb_firewall_rule() Advanced parameter must receive, by parameter name.
		$want = [
			'agateway_in' => 'GW_IN', 'agateway_out' => 'GW_OUT', 'aproto_in' => 'tcp', 'aproto_out' => 'udp',
			'adest_in' => 'AddrIn', 'asrc_out' => 'AddrOut', 'aports_in' => 'PortsIn', 'aports_out' => 'PortsOut',
			'aaddrnot_in' => $flag('autoaddrnot_in'), 'aaddrnot_out' => $flag('autoaddrnot_out'),
			'anot_in' => $flag('autonot_in'), 'anot_out' => $flag('autonot_out'),
		];
		$params = array_map(static fn (ReflectionParameter $p): string => $p->getName(),
		    array_slice((new ReflectionFunction('pfb_firewall_rule'))->getParameters(), 4));
		$this->assertCount(12, $params, 'pfb_firewall_rule() takes twelve Advanced parameters');

		foreach (['Deny_Both', 'Permit_Both'] as $action) {
			$this->assertSame([], self::warnings(static fn () => pfb_determine_list_detail($action, '', 'pfblockernglistsv4', '0')));
			$pfbarr = $GLOBALS['pfbarr'];

			$expected = [];
			foreach ($params as $param) {
				$this->assertArrayHasKey($param, $want, "pfb_firewall_rule() parameter \${$param} is an Advanced key");
				$expected[] = $want[$param];
			}
			$this->assertSame($expected, pfb_list_rule_args($pfbarr), "{$action}: argument order");

			$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], $buckets);
			pfb_firewall_rule($action, 'pfB_unit_v4', '_v4', 'enabled', ...pfb_list_rule_args($pfbarr));
			$built_now = array_intersect_key($GLOBALS['pfb'], $buckets);

			// The literal argument list the update pass used before the helper.
			$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], $buckets);
			pfb_firewall_rule($action, 'pfB_unit_v4', '_v4', 'enabled', $pfbarr['agateway_in'], $pfbarr['agateway_out'],
			    $pfbarr['aaddrnot_in'], $pfbarr['aaddr_in'], $pfbarr['aports_in'], $pfbarr['aproto_in'], $pfbarr['anot_in'],
			    $pfbarr['aaddrnot_out'], $pfbarr['aaddr_out'], $pfbarr['aports_out'], $pfbarr['aproto_out'], $pfbarr['anot_out']);
			$built_old = array_intersect_key($GLOBALS['pfb'], $buckets);

			$this->assertNotSame([], array_filter($built_now), "{$action}: a rule was built");
			$this->assertSame(self::withoutCreated($built_old), self::withoutCreated($built_now), "{$action}: the rule changed");
		}
	}

	/**
	 * Scenario — no other read of an Advanced key can warn.
	 *
	 * Given: pfblockerng.inc and pfblockerng_apply.inc.
	 * When:  every literal read of one of the twelve $pfbarr keys is found.
	 * Then:  each is guarded with `?? ''` (the download loop and the list detail both
	 *        read aaddrnot_* for a list that may have no config row).
	 */
	public function test_every_other_read_of_an_advanced_key_is_guarded(): void
	{
		$dir = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/';
		$found = 0;
		foreach (['pfblockerng.inc', 'pfblockerng_apply.inc'] as $file) {
			$src = (string) file_get_contents($dir . $file);
			$found += preg_match_all("/\\\$pfbarr\\['(" . implode('|', self::KEYS) . ")'\\]/", $src);
			foreach (self::unguardedReads($src) as [$line, $key]) {
				$this->fail("{$file}:{$line} reads \$pfbarr['{$key}'] unguarded");
			}
		}
		$this->assertGreaterThanOrEqual(4, $found, 'the aaddrnot_* reads are found');
	}

	/**
	 * Scenario — the guard scan flags an unguarded read and nothing safe.
	 *
	 * Given: one source line.
	 * When:  the scan reads it.
	 * Then:  it reports exactly the unguarded keys: a ??, isset() / empty() guard or a write is not one.
	 */
	#[DataProvider('scanProvider')]
	public function test_the_guard_scan_flags_only_unguarded_reads(string $line, array $keys): void
	{
		$this->assertSame($keys, array_column(self::unguardedReads($line), 1));
	}

	/**
	 * Scenario — a rule names the aliases that limit it whatever they hold (issue #6048).
	 *
	 * Given: a list limited to a port and an address alias that hold an entry, are empty, or are gone.
	 * When:  the rules are built.
	 * Then:  they carry both limits, so pfSense skips a rule it cannot resolve instead of loading it unlimited.
	 */
	#[DataProvider('limitProvider')]
	public function test_a_rule_keeps_the_aliases_that_limit_it(string $ports, string $address): void
	{
		$row = [];
		foreach (['_in', '_out'] as $dir) {
			$row += ["autoproto{$dir}" => 'tcp', "agateway{$dir}" => 'default', "autonot{$dir}" => '', "autoaddrnot{$dir}" => '',
				"autoports{$dir}" => 'on', "aliasports{$dir}" => $ports, "autoaddr{$dir}" => 'on', "aliasaddr{$dir}" => $address];
		}
		$this->seedRow($row);

		foreach (['Deny_Both' => 'deny', 'Permit_Both' => 'permit', 'Match_Both' => 'match'] as $action => $bucket) {
			pfb_determine_list_detail($action, '', 'pfblockernglistsv4', '0');
			pfb_firewall_rule($action, 'pfB_unit_v4', '_v4', 'enabled', ...pfb_list_rule_args($GLOBALS['pfbarr']));
			[$in]	= $GLOBALS['pfb']["{$bucket}_inbound"];
			[$out]	= $GLOBALS['pfb']["{$bucket}_outbound"];

			$this->assertSame(['address' => $address, 'port' => $ports], $in['destination'], $action);
			$this->assertSame(['address' => $address], $out['source'], $action);
			$this->assertSame(['address' => 'pfB_unit_v4', 'port' => $ports], $out['destination'], $action);
		}
	}

	/** @return array<string, array{string, string}> [port alias, address alias] */
	public static function limitProvider(): array
	{
		return [
			'aliases with entries' => ['PortsIn', 'AddrIn'],
			'empty aliases'        => ['EmptyPorts', 'EmptyAlias'],
			'aliases that are gone' => ['NoSuchPorts', 'NoSuchAlias'],
		];
	}
}
