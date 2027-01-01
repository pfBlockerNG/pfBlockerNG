<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #6799: the Feeds page and the group editor offer Phishing Army once, in its Adblock form, at the address that
 * serves it. The provider's Extended list is the same list now, so it stays in the catalog as discontinued.
 */
#[CoversFunction('convert_feeds_json')]
final class FeedsPhishingArmyTest extends TestCase
{
	private const CATALOG = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_feeds.json';

	private mixed $savedPfb = NULL;
	private mixed $savedConfig = NULL;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['pfb']['feeds'] = self::CATALOG;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		$GLOBALS['config'] = $this->savedConfig;
	}

	public function testPhishingArmyIsOfferedOnceInItsAdblockForm(): void
	{
		$offered = [];
		foreach (convert_feeds_json()['dnsbl'] as $group => $data) {
			foreach ($data['feeds'] as $feed) {
				foreach ([$feed, ...($feed['alternate'] ?? [])] as $choice) {
					if (str_contains($choice['url'], 'phishing.army/')) {
						$offered["{$group}/{$choice['header']}"] = $choice['url'];
					}
				}
			}
		}
		$this->assertSame(
			['Compilation/PhishingArmy' => 'https://phishing.army/download/phishing-army-adblock.txt'],
			$offered
		);
	}

	public function testTheExtendedListIsDiscontinuedAndNamesTheFeedThatStays(): void
	{
		$catalog = json_decode((string) file_get_contents(self::CATALOG), TRUE);
		$feed = array_column($catalog['dnsbl']['Firebog_Malicious']['feeds'], NULL, 'header')['Phishing_Army'] ?? [];
		$this->assertSame('discontinued', $feed['status'] ?? NULL);
		$this->assertSame('Discontinued. The same list as Phishing Army.', $feed['info'] ?? NULL);
	}
}
