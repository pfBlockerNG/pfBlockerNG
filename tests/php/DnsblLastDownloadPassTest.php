<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblUpdatePassTrait.php';

/**
 * A DNSBL feed keeps its last download ("{header}.orig") as long as it is configured, also when its built list is missing (an
 * Update that was cut off, a build that failed). The next Update builds the list again from it when the source is not
 * reachable. Only the downloads of feeds that are no longer configured are removed.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblLastDownloadPassTest extends TestCase
{
	use DnsblUpdatePassTrait;

	/** @return list<string> the feeds with a download */
	private function downloads(): array
	{
		return array_map(static fn (string $path): string => basename($path, '.orig'), glob("{$GLOBALS['pfb']['dnsorigdir']}/*.orig") ?: []);
	}

	private function loseList(string $name): void
	{
		$this->assertTrue(unlink("{$GLOBALS['pfb']['dnsdir']}/{$name}.txt"), 'given: the list is not staged');
	}

	public function testAFeedWithoutItsListIsBuiltFromTheLastDownloadWhenItsSourceIsDown(): void
	{
		$this->loadFeeds('Lost', 'Other');
		$this->loseList('Lost');
		unlink("{$this->dir}/Lost.source");

		$log = $this->pass();

		$this->assertSame('old.lost.example', $this->published('Lost'), $log);
		$this->assertSame('old.other.example', $this->published('Other'), $log);
	}

	public function testAReachableSourceIsStillDownloaded(): void
	{
		$this->loadFeeds('Lost', 'Other');
		$this->loseList('Lost');
		$this->source('Lost', 'new');

		$log = $this->pass();

		$this->assertSame('new.lost.example', $this->published('Lost'), $log);
	}

	/** Hold: the feed is downloaded once. */
	public function testAHoldFeedKeepsItsCopy(): void
	{
		$this->loadFeeds('Lost', 'Other');
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/state', 'Hold');
		$this->loseList('Lost');
		$this->source('Lost', 'new');

		$log = $this->pass();

		$this->assertSame('old.lost.example', $this->published('Lost'), $log);
	}

	/** @return array<string, array{callable(): void}> */
	public static function removals(): array
	{
		return [
			'the group is deleted' => [static fn () => config_del_path('installedpackages/pfblockerngdnsbl/config/0')],
			'the feed is disabled' => [static fn () => config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/state', 'Disabled')],
		];
	}

	#[DataProvider('removals')]
	public function testTheDownloadOfARemovedFeedGoesWithOrWithoutItsList(callable $remove): void
	{
		$this->loadFeeds('Gone', 'Other');
		file_put_contents("{$GLOBALS['pfb']['dnsorigdir']}/Older.orig", "older.example\n");
		$this->assertSame(['Gone', 'Older', 'Other'], $this->downloads(), 'given');
		$remove();

		$this->pass();

		$this->assertSame(['Other'], $this->downloads());
		$this->assertSame('not in the manifest', $this->published('Gone'));
	}

	/** With no list staged at all, as after the boot of a RAM disk, the downloads of removed feeds go too. */
	public function testARemovedFeedLosesItsDownloadWhenNoListIsStaged(): void
	{
		$this->loadFeeds('Gone', 'Other');
		$this->loseList('Gone');
		$this->loseList('Other');
		config_del_path('installedpackages/pfblockerngdnsbl/config/0');

		$log = $this->pass();

		$this->assertSame(['Other'], $this->downloads());
		$this->assertSame('old.other.example', $this->published('Other'), $log);
	}

	/** DNSBL off with the feeds still configured: their downloads stay for the day it is on again. */
	public function testDnsblOffKeepsTheDownloads(): void
	{
		$this->loadFeeds('Lost', 'Other');
		$this->loseList('Lost');
		PfbConfig::write('dnsbl/pfb_dnsbl', '');

		$this->pass();

		$this->assertSame(['Lost', 'Other'], $this->downloads());
	}
}
