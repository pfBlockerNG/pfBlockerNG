<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/SyncPolicyFixtureTrait.php';

/**
 * Issue #3451 — pfb_sync_policy_merge() refuses hostile or malformed input.
 *
 * Both whole inputs are validated before any output is built; a refusal is an
 * \InvalidArgumentException that names the section and never echoes a value or a non-integer
 * path key, and it raises no PHP diagnostic.
 *
 * Every case starts from a pair of snapshots that merge cleanly (testBaselinePairMerges...)
 * and changes exactly one position, so only that position can be the reason for the refusal.
 * String payloads contain EVILVALUE so a value echoed into the message is caught.
 *
 * The success-path contract lives in SyncPolicyMergeTest.
 */
#[CoversFunction('pfb_sync_policy_merge')]
final class SyncPolicyMergeRefusalTest extends TestCase
{
	use SyncPolicyFixtureTrait;

	/** Marks a path to be removed rather than set. */
	private const UNSET = "\0unset";
	private const ID    = '6f1e4ab2-93c5-4d07-8a1b-2c3d4e5f6071';

	// ---- baseline ------------------------------------------------------------------------

	/** @return array<string,mixed> */
	private static function feed(string $id, bool $receiver): array
	{
		return ['id' => $id, 'name' => 'Feed', 'state' => 'Enabled', 'format' => 'auto', 'url' => 'https://feeds.example/']
			+ ($receiver ? ['srcint' => 'LOCAL-SENTINEL-srcint'] : []);
	}

	/** @return array<string,mixed> */
	private static function groupRow(string $alias, bool $receiver): array
	{
		return [
			'aliasname' => $alias, 'action' => 'Deny_Inbound', 'item' => [0 => ['kind' => 'feed', 'state' => 'Enabled', 'feed' => self::ID]],
		] + ($receiver ? ['agateway_in' => "LOCAL-SENTINEL-{$alias}"] : []);
	}

	/** @return array<string,mixed> */
	private static function item(string $xml, bool $receiver): array
	{
		return ['title' => "Title {$xml}", 'xml' => $xml, 'feed' => 'f', 'size' => '1', 'selected' => 'on']
			+ ($receiver ? ['username' => "SECRET-user-{$xml}", 'password' => "SECRET-pass-{$xml}"] : []);
	}

	/** @return array<string,mixed> one valid section of every kind, as sender ($receiver = FALSE) or receiver */
	private static function snapshot(bool $receiver): array
	{
		return [
			'pfblockerng'            => ['config' => [0 => ['pfb_keep' => $receiver ? 'old' : 'on']
				+ ($receiver ? ['log_syslog' => 'LOCAL-SENTINEL-syslog'] : [])]],
			'pfblockerngfeedsv4'     => ['config' => [0 => self::feed(self::ID, $receiver)]],
			'pfblockernggroupsv4'    => ['config' => [0 => self::groupRow('Alpha', $receiver)]],
			'pfblockernggroupsv6'    => ['config' => [0 => self::groupRow('Gamma', $receiver)]],
			'pfblockerngafrica'      => ['config' => [0 => [
				'aliasname' => 'Africa', 'action' => 'Deny_Inbound',
			] + ($receiver ? ['agateway_in' => 'LOCAL-SENTINEL-gw'] : [])]],
			'pfblockerngfeedsdnsbl'  => ['config' => [0 => self::feed(self::ID, $receiver)]],
			'pfblockernggroupsdnsbl' => ['config' => [0 => self::groupRow('Beta', $receiver)]],
			'pfblockerngblacklist'   => ['blacklist_enable' => 'on', 'item' => [
				0 => self::item('shallalist', $receiver), 1 => self::item('ut1', $receiver),
			]],
			'pfblockerngglobal'      => ['feed_foo' => 'on'] + ($receiver ? ['alertrefresh' => 'LOCAL-SENTINEL-alert'] : []),
			'pfblockerngsafesearch'  => ['safesearch_enable' => 'on'],
		];
	}

	/**
	 * @param 'incoming'|'current' $side
	 * @return array{0: array<string,mixed>, 1: array<string,mixed>, 2: string} [incoming, current, section named by the refusal]
	 */
	private static function pair(string $side, string $path, mixed $value): array
	{
		$trees    = ['incoming' => self::snapshot(FALSE), 'current' => self::snapshot(TRUE)];
		$segments = explode('/', $path);
		$section  = $segments[0];
		if ($value === self::UNSET) {
			$last = array_pop($segments);
			$node = &$trees[$side];
			foreach ($segments as $segment) {
				$node = &$node[$segment];
			}
			unset($node[$last]);
		} else {
			self::setPath($trees[$side], $segments, $value);
		}
		return [$trees['incoming'], $trees['current'], $section];
	}

	// ---- providers -----------------------------------------------------------------------

	/** @return array<string,array{array<string,mixed>,array<string,mixed>,string}> */
	public static function refusals(): array
	{
		$cases = [];
		$add   = static function (string $name, string $side, string $path, mixed $value) use (&$cases): void {
			$cases["{$side} {$path} = {$name}"] = self::pair($side, $path, $value);
		};

		// A leaf is a string or []: anything else, at every kind of leaf position.
		$badLeaves = [
			'int 0' => 0, 'int 1' => 1, 'true' => TRUE, 'false' => FALSE, 'null' => NULL, 'float' => 1.5,
			'list' => ['a'], 'map' => ['a' => ['b']], 'evil list' => ['EVILVALUE'], 'evil map' => ['a' => ['EVILVALUE']],
		];
		$leafPaths = [
			'pfblockerng/config/0/pfb_keep',
			'pfblockerngafrica/config/0/action',
			'pfblockerngglobal/feed_foo',
			'pfblockerngsafesearch/safesearch_enable',
			'pfblockernggroupsv4/config/0/action',
			'pfblockernggroupsv4/config/0/item/0/state',
			'pfblockerngfeedsv4/config/0/url',
			'pfblockerngblacklist/blacklist_enable',
			'pfblockerngblacklist/item/0/title',
		];
		foreach ($leafPaths as $path) {
			foreach ($badLeaves as $name => $value) {
				$add($name, 'incoming', $path, $value);
			}
		}

		// A section is an array; an empty incoming string is not an empty section.
		foreach (['pfblockerng', 'pfblockernggroupsv4', 'pfblockerngafrica', 'pfblockerngglobal', 'pfblockerngblacklist'] as $section) {
			foreach (['string' => 'EVILVALUE', 'empty string' => '', 'int' => 1] as $name => $value) {
				$add($name, 'incoming', $section, $value);
			}
			foreach (['string' => 'EVILVALUE', 'int' => 1] as $name => $value) {
				$add($name, 'current', $section, $value);
			}
		}

		// Container positions hold arrays.
		foreach (['pfblockerng', 'pfblockernggroupsv4', 'pfblockerngafrica'] as $section) {
			foreach (['string' => 'EVILVALUE', 'empty string' => '', 'int' => 1] as $name => $value) {
				$add($name, 'incoming', "{$section}/config", $value);
			}
		}
		foreach (['pfblockerng/config/0', 'pfblockerngafrica/config/0'] as $path) {
			foreach (['string' => 'EVILVALUE', 'int' => 1] as $name => $value) {
				$add($name, 'incoming', $path, $value);
			}
		}
		foreach (['string' => 'EVILVALUE', 'int' => 1] as $name => $value) {
			$add($name, 'incoming', 'pfblockernggroupsv4/config/0', $value);
			$add($name, 'incoming', 'pfblockernggroupsv4/config/0/item/0', $value);
			$add($name, 'incoming', 'pfblockerngfeedsv4/config/0', $value);
		}
		foreach (['string' => 'EVILVALUE', 'empty string' => ''] as $name => $value) {
			$add($name, 'incoming', 'pfblockernggroupsv4/config/0/item', $value);
		}
		foreach (['string' => 'EVILVALUE', 'int' => 1, 'empty string' => ''] as $name => $value) {
			$add($name, 'incoming', 'pfblockerngblacklist/item', $value);
			$add($name, 'incoming', 'pfblockerngblacklist/item/0', $value);
		}
		// Receiver side: a non-empty non-array group row or blacklist container is corrupt.
		foreach (['pfblockernggroupsv4/config/0', 'pfblockerngblacklist/item', 'pfblockerngblacklist/item/0'] as $path) {
			$add('string', 'current', $path, 'EVILVALUE');
		}

		// aliasname: a non-empty string of word characters, unique per side, in every G section.
		$badAliases = [
			'missing' => self::UNSET, 'empty' => '', 'empty list' => [], 'int' => 7, 'space' => 'a b EVILVALUE',
			'dash' => 'a-EVILVALUE', 'umlaut' => 'ü', 'semicolon' => 'EVILVALUE;rm', 'traversal' => 'a/../EVILVALUE',
			'newline' => "a\nEVILVALUE", 'zero' => '0',
		];
		foreach (['pfblockernggroupsv4', 'pfblockernggroupsv6', 'pfblockernggroupsdnsbl'] as $section) {
			foreach ($badAliases as $name => $value) {
				$add($name, 'incoming', "{$section}/config/0/aliasname", $value);
			}
			foreach (['missing' => self::UNSET, 'empty' => '', 'empty list' => [], 'space' => 'a b EVILVALUE', 'zero' => '0'] as $name => $value) {
				$add($name, 'current', "{$section}/config/0/aliasname", $value);
			}
			// The editor caps IPv4/IPv6 aliasnames at 24 characters (pfB_ + name + _v? must fit pf's 31); DNSBL has no cap.
			if ($section !== 'pfblockernggroupsdnsbl') {
				$add('25 characters', 'incoming', "{$section}/config/0/aliasname", str_repeat('a', 25));
				$add('25 characters', 'current', "{$section}/config/0/aliasname", str_repeat('a', 25));
			}
			foreach (['incoming', 'current'] as $side) {
				$pair = self::pair($side, "{$section}/config/0/aliasname", 'EVILVALUEdup');
				$i    = $side === 'incoming' ? 0 : 1;
				$pair[$i][$section]['config'][1] = $pair[$i][$section]['config'][0];
				$cases["{$side} duplicate aliasname ({$section})"] = $pair;
			}
		}

		// The ID of a feed: a UUIDv4, unique per side.
		foreach (['pfblockerngfeedsv4', 'pfblockerngfeedsdnsbl'] as $section) {
			foreach (['incoming', 'current'] as $side) {
				foreach (['missing' => self::UNSET, 'empty' => '', 'a name' => 'EVILVALUE', 'upper case' => strtoupper(self::ID), 'newline' => self::ID . "\n", 'int' => 5, 'list' => ['EVILVALUE']] as $name => $value) {
					$add($name, $side, "{$section}/config/0/id", $value);
				}
				$pair = self::pair($side, "{$section}/config/1", self::feed(self::ID, FALSE));
				$cases["{$side} duplicate id ({$section})"] = $pair;
			}
			// Its name: already normalised (no \W); '' and [] are fine and not listed here.
			foreach (['space' => 'bad EVILVALUE name', 'dash' => 'a-EVILVALUE', 'bang' => 'EVILVALUE!', 'int' => 5, 'list' => ['EVILVALUE']] as $name => $value) {
				$add($name, 'incoming', "{$section}/config/0/name", $value);
			}
		}

		// A feed's request headers (issue #4983) are a list of names with their values, nothing else.
		$header = ['name' => 'X-Key', 'value' => '{token}'];
		foreach (['no list' => ['a' => 'EVILVALUE'], 'a string for the list' => ['item' => 'EVILVALUE'],
			'a second key' => ['item' => [$header], 'EVILVALUE' => 'x'], 'a named header' => ['item' => ['EVILVALUE' => $header]],
			'a string for a header' => ['item' => ['EVILVALUE']], 'no value' => ['item' => [['name' => 'EVILVALUE']]],
			'a third key' => ['item' => [$header + ['EVILVALUE' => 'x']]], 'a list for a name' => ['item' => [['name' => ['EVILVALUE']] + $header]],
			'a list for a value' => ['item' => [['value' => ['EVILVALUE']] + $header]]] as $name => $value) {
			$add($name, 'incoming', 'pfblockerngfeedsv4/config/0/headers', $value);
		}

		$add('a list of headers', 'incoming', 'pfblockernggroupsv4/config/0/item/0/headers', ['item' => [['name' => 'X-Key', 'value' => 'EVILVALUE']]]);

		// Blacklist item identity: the repo's blacklist identity (/^[A-Za-z0-9,_-]+$/, not '0'), no comma, unique per side.
		foreach (['incoming', 'current'] as $side) {
			$badIds = [
				'missing' => self::UNSET, 'empty' => '', 'empty list' => [], 'int' => 5, 'zero' => '0', 'dot' => 'a.EVILVALUE',
				'comma' => 'a,EVILVALUE', 'semicolon' => 'EVILVALUE;id', 'space' => 'a EVILVALUE', 'umlaut' => 'ü',
				'newline' => "a\nEVILVALUE",
			];
			foreach ($badIds as $name => $value) {
				$add($name, $side, 'pfblockerngblacklist/item/0/xml', $value);
			}
			$pair = self::pair($side, 'pfblockerngblacklist/item/0/xml', 'EVILVALUExml');
			$pair[$side === 'incoming' ? 0 : 1]['pfblockerngblacklist']['item'][1]['xml'] = 'EVILVALUExml';
			$cases["{$side} duplicate xml"] = $pair;
		}

		return $cases;
	}

	// ---- tests ---------------------------------------------------------------------------

	public function testBaselinePairMergesSoRefusalsAreAttributableToOneBadPosition(): void
	{
		$out = $this->assertNoDiagnostics(static fn (): array => pfb_sync_policy_merge(self::snapshot(FALSE), self::snapshot(TRUE)));
		$this->assertSame('LOCAL-SENTINEL-Alpha', $out['pfblockernggroupsv4']['config'][0]['agateway_in']);
		$this->assertSame('SECRET-user-shallalist', $out['pfblockerngblacklist']['item'][0]['username']);
		$this->assertSame('on', $out['pfblockerng']['config'][0]['pfb_keep']);
	}

	/**
	 * @param array<string,mixed> $incoming
	 * @param array<string,mixed> $current
	 */
	#[DataProvider('refusals')]
	public function testHostileInputIsRefusedWithoutDiagnostics(array $incoming, array $current, string $section): void
	{
		$diagnostics = [];
		$caught      = NULL;

		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			pfb_sync_policy_merge($incoming, $current);
		} catch (InvalidArgumentException $e) {
			$caught = $e;
		} finally {
			restore_error_handler();
		}

		$this->assertInstanceOf(InvalidArgumentException::class, $caught, 'hostile input must be refused');
		$this->assertStringContainsString($section, $caught->getMessage(), 'the message names the section');
		$this->assertStringNotContainsString('EVILVALUE', $caught->getMessage(), 'the message never echoes a value');
		$this->assertSame([], $diagnostics, 'refusal must not raise a PHP diagnostic: ' . implode('; ', $diagnostics));
	}

	// Spec: local content from the sender is ignored, not validated, so hostile shapes there are no refusal.
	public function testInjectedLocalsOfAnyShapeAreIgnoredNotRefused(): void
	{
		$incoming = self::snapshot(FALSE);
		$hostile  = [
			'pfblockerngfeedsv4/config/0/srcint'       => ['a' => ['EVILVALUE']],
			'pfblockernggroupsv4/config/0/agateway_out' => 7,
			'pfblockerng/config/0/log_syslog'          => ['EVILVALUE'],
			'pfblockerngafrica/config/0/agateway_in'   => ['EVILVALUE'],
			'pfblockerngglobal/alertrefresh'           => [1],
			'pfblockerngglobal/widget-x'               => ['EVILVALUE'],
			'pfblockerngblacklist/item/0/username'     => ['EVILVALUE'],
			'pfblockerngblacklist/item/0/password'     => 5,
		];
		foreach ($hostile as $path => $value) {
			self::setPath($incoming, explode('/', $path), $value);
		}
		$current = self::snapshot(TRUE);

		$out = $this->assertNoDiagnostics(static fn (): array => pfb_sync_policy_merge($incoming, $current));

		$this->assertSame('LOCAL-SENTINEL-srcint', $out['pfblockerngfeedsv4']['config'][0]['srcint']);
		$this->assertSame('LOCAL-SENTINEL-Alpha', $out['pfblockernggroupsv4']['config'][0]['agateway_in']);
		$this->assertArrayNotHasKey('agateway_out', $out['pfblockernggroupsv4']['config'][0]);
		$this->assertSame('LOCAL-SENTINEL-syslog', $out['pfblockerng']['config'][0]['log_syslog']);
		$this->assertSame('LOCAL-SENTINEL-gw', $out['pfblockerngafrica']['config'][0]['agateway_in']);
		$this->assertSame('LOCAL-SENTINEL-alert', $out['pfblockerngglobal']['alertrefresh']);
		$this->assertArrayNotHasKey('widget-x', $out['pfblockerngglobal']);
		$this->assertSame('SECRET-user-shallalist', $out['pfblockerngblacklist']['item'][0]['username']);
		$this->assertSame('SECRET-pass-shallalist', $out['pfblockerngblacklist']['item'][0]['password']);
		$this->assertStringNotContainsString('EVILVALUE', serialize($out));
	}

	// Keys are payload content too, and #3452 shows the reason on the Sync page: only list positions survive.
	public function testRefusalMessageKeepsOnlyIntegerPathSegments(): void
	{
		$feed = self::snapshot(FALSE);
		$feed['pfblockerngglobal']['feed_evilvalue'] = 1;
		$idx = self::snapshot(FALSE);
		$idx['pfblockernggroupsv4']['config'][1] = ['action' => 'Deny_Inbound'];
		$leaf = self::snapshot(FALSE);
		$leaf['pfblockernggroupsv4']['config'][0]['row-evilvalue'] = 1;

		$expected = [
			'global key' => [$feed, 'pfblockerngglobal/*'],
			'row index'  => [$idx, 'pfblockernggroupsv4/*/1'],
			'row leaf'   => [$leaf, 'pfblockernggroupsv4/*/0/*'],
		];
		foreach ($expected as $label => [$incoming, $path]) {
			try {
				pfb_sync_policy_merge($incoming, self::snapshot(TRUE));
				$this->fail("{$label}: the payload must be refused");
			} catch (InvalidArgumentException $e) {
				$this->assertSame("pfb_sync_policy_merge: invalid incoming value at {$path}", $e->getMessage(), $label);
			}
		}
	}
}
