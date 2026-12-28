<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4608: an Update leaves out an IP group whose name would become a reserved one, and keeps its stored name. The
 * policy sync takes such a group on either side, or one of them would stop the sync of all settings until it is renamed.
 * Any other name with special characters is still refused: the next Update of that node cleans it.
 */
#[CoversFunction('pfb_sync_policy_merge')]
#[CoversFunction('pfb_ip_group_name_becomes_reserved')]
final class SyncPolicyReservedGroupNameTest extends TestCase
{
	private const V4 = 'pfblockernglistsv4';

	/** @return array<string, mixed> */
	private static function group(string $name, string $header = 'Feed'): array
	{
		return ['aliasname' => $name, 'action' => 'Deny_Inbound', 'cron' => 'EveryDay',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://192.0.2.200/list.txt', 'header' => $header]]];
	}

	/** @param array<string, mixed> ...$groups @return array<string, mixed> */
	private static function section(string $section, array ...$groups): array
	{
		return [$section => ['config' => $groups]];
	}

	/** @return array<string, array{string, string}> */
	public static function leftOutProvider(): array
	{
		return [
			'IPv4, DNSBL IP'     => [self::V4, 'DNSBL-IP'],
			'IPv6, a continent'  => ['pfblockernglistsv6', 'N-America'],
			'DoT/DoQ Block'      => [self::V4, 'DoT_Block.'],
			'DNS Redirect'       => [self::V4, 'DNS_Re.direct'],
			'an aggregate'       => [self::V4, 'Deny _Aggregated'],
			'many of them'       => [self::V4, 'D-N-S-B-L-I-P------------------'],
			'64 characters'      => [self::V4, 'DNSBLIP' . str_repeat('-', 57)],
		];
	}

	#[DataProvider('leftOutProvider')]
	public function testTheReceiverTakesSuchAGroup(string $section, string $name): void
	{
		$merged = pfb_sync_policy_merge(self::section($section, self::group($name), self::group('Watch')), self::section($section, self::group('Watch')));

		$this->assertSame([$name, 'Watch'], array_column($merged[$section]['config'], 'aliasname'));
	}

	#[DataProvider('leftOutProvider')]
	public function testAReceiverThatHoldsOneTakesTheSendersGroups(string $section, string $name): void
	{
		$own = ['srcint' => 'lan'] + self::group($name);

		$merged = pfb_sync_policy_merge(self::section($section, self::group('Watch')), self::section($section, $own));
		$this->assertSame(['Watch'], array_column($merged[$section]['config'], 'aliasname'), 'a group the sender does not have goes');

		$merged = pfb_sync_policy_merge(self::section($section, self::group($name)), self::section($section, $own));
		$this->assertSame('lan', $merged[$section]['config'][0]['srcint'], 'one that both have keeps the local values');
	}

	public function testItsHeadersMayHaveSpecialCharacters(): void
	{
		// An Update cleans the Headers of the groups it uses, not those of a group it leaves out.
		$merged = pfb_sync_policy_merge(self::section(self::V4, self::group('DNSBL-IP', 'My-Feed')), []);

		$this->assertSame('My-Feed', $merged[self::V4]['config'][0]['row'][0]['header']);
	}

	/** @return array<string, array{string, array<string, mixed>, bool}> section, group, refused on the receiver's side too */
	public static function refusedProvider(): array
	{
		return [
			'another name'                       => [self::V4, self::group('Bad-Name'), TRUE],
			'next to a reserved one'             => [self::V4, self::group('DNSBL-IP2'), TRUE],
			'a DNSBL group'                      => ['pfblockerngdnsbl', self::group('DNSBL-IP'), TRUE],
			'too long without them'              => [self::V4, self::group('DoT_Block_' . str_repeat('a', 15) . '.'), TRUE],
			'too long with them'                 => [self::V4, self::group('DNSBLIP' . str_repeat('-', 58)), TRUE],
			'a Header in another group'          => [self::V4, self::group('Watch', 'My-Feed'), FALSE],
			'a Header, a reserved name itself'   => [self::V4, self::group('Asia', 'My-Feed'), FALSE],
		];
	}

	/** @param array<string, mixed> $group */
	#[DataProvider('refusedProvider')]
	public function testAnythingElseIsStillRefused(string $section, array $group, bool $both): void
	{
		$refused = static function (array $incoming, array $current): bool {
			try {
				pfb_sync_policy_merge($incoming, $current);
			} catch (\InvalidArgumentException) {
				return TRUE;
			}
			return FALSE;
		};

		$this->assertTrue($refused(self::section($section, $group), []), 'from the sender');
		$this->assertSame($both, $refused(self::section($section, self::group('Watch')), self::section($section, $group)), 'on the receiver');
	}

	public function testTheSameNameTwiceIsStillRefused(): void
	{
		$this->expectException(\InvalidArgumentException::class);
		pfb_sync_policy_merge(self::section(self::V4, self::group('DNSBL-IP'), self::group('DNSBL-IP')), []);
	}
}
