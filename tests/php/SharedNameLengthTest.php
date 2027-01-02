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
}
