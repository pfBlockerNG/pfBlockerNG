<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6529: shared feed and group name checks cap length at 128 characters
 * (24 for IP groups) so names arriving via the settings API, sync, or restore
 * stay within filesystem and gettext() bounds while preserving stored names.
 */
#[CoversFunction('pfb_shared_name_check')]
#[CoversFunction('pfb_core_feed_name_valid')]
#[CoversFunction('pfb_core_shared_feeds')]
final class SharedNameLengthTest extends TestCase
{
	public function testSharedNameCheckCapsAt128Characters(): void
	{
		$check = pfb_shared_name_check();

		$this->assertNull($check(str_repeat('a', 128)), '128-character word must be accepted');
		$this->assertIsString($check(str_repeat('a', 129)), '129-character word must be refused');
		$this->assertIsString($check(str_repeat('a', 5000)), 'over-4096-character name must be refused');
	}

	public function testCoreFeedNameValidEnforcesGroupLengthLimits(): void
	{
		$this->assertTrue(pfb_core_feed_name_valid(str_repeat('g', 24), 'ipv4'));
		$this->assertFalse(pfb_core_feed_name_valid(str_repeat('g', 25), 'ipv4'));
		$this->assertTrue(pfb_core_feed_name_valid(str_repeat('g', 24), 'ipv6'));
		$this->assertFalse(pfb_core_feed_name_valid(str_repeat('g', 25), 'ipv6'));

		$this->assertTrue(pfb_core_feed_name_valid(str_repeat('d', 128), 'dnsbl'));
		$this->assertFalse(pfb_core_feed_name_valid(str_repeat('d', 129), 'dnsbl'));
	}

	public function testCoreSharedFeedsSkipsOverlongStoredDnsblGroups(): void
	{
		$hadConfig = array_key_exists('config', $GLOBALS);
		$savedConfig = $GLOBALS['config'] ?? NULL;
		$at128 = str_repeat('d', 128);
		$at129 = str_repeat('d', 129);
		try {
			$GLOBALS['config'] = [
				'installedpackages' => [
					'pfblockernggroupsdnsbl' => [
						'config' => [
							['aliasname' => $at128, 'action' => 'unbound', 'item' => []],
							['aliasname' => $at129, 'action' => 'unbound', 'item' => []],
						],
					],
				],
			];
			$native = pfb_core_shared_feeds('feeds/dnsbl', static fn(): array => []);
			$this->assertSame([$at128], array_column($native['groups'], 'name'));
		} finally {
			if ($hadConfig) {
				$GLOBALS['config'] = $savedConfig;
			} else {
				unset($GLOBALS['config']);
			}
		}
	}

	public function testUpgradeShortensOverlongDnsblGroupAndFeedNamesWithoutDisabling(): void
	{
		$longGroup = str_repeat('g', 129);
		$longFeed = str_repeat('f', 129);

		$dnsbl = new PfbFeedsConversion('dnsbl', [], NULL);
		$dnsblGroups = $dnsbl->groups([[
			'aliasname' => $longGroup,
			'action'    => 'unbound',
			'cron'      => 'Never',
			'row'       => [['header' => $longFeed, 'url' => 'https://lists.example/a.txt', 'state' => 'ON', 'format' => 'auto']],
		]]);
		$this->assertCount(1, $dnsblGroups);
		$this->assertSame(PFB_SHARED_NAME_MAX, strlen($dnsblGroups[0]['aliasname']));
		$this->assertSame('unbound', $dnsblGroups[0]['action'], 'overlong 4.0 DNSBL group stays enabled after shortening');
		$this->assertCount(1, $dnsbl->feeds);
		$this->assertSame(PFB_SHARED_NAME_MAX, strlen($dnsbl->feeds[0]['name']));
		$this->assertSame('Enabled', $dnsblGroups[0]['item'][0]['state'], 'overlong 4.0 DNSBL feed stays enabled after shortening');

		$ipv4 = new PfbFeedsConversion('ipv4', [], NULL);
		$ipv4Groups = $ipv4->groups([[
			'aliasname' => 'MyIP',
			'action'    => 'Deny_Inbound',
			'cron'      => 'Never',
			'row'       => [['header' => $longFeed, 'url' => 'https://lists.example/ip.txt', 'state' => 'ON', 'format' => 'auto']],
		]]);
		$this->assertCount(1, $ipv4->feeds);
		$this->assertSame(PFB_SHARED_NAME_MAX, strlen($ipv4->feeds[0]['name']));
		$this->assertSame('Enabled', $ipv4Groups[0]['item'][0]['state'], 'overlong 4.0 IPv4 feed stays enabled after shortening');
	}
}
