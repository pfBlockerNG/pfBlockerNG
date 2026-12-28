<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblAddressPassTrait.php';

/**
 * Scenario: DNSBL Category is on, and the schedule has downloaded its database again (issue #4101).
 *
 * The download leaves "ut1/ut1.update". The next scheduled Update reads the selected categories of that database again; the
 * other feeds keep their schedule. Without a new database the categories are left as they are.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblCategoryScheduledPassTest extends TestCase
{
	use DnsblAddressPassTrait;

	/** The category "adult" of UT1 and the feed Ads, loaded; from now on the passes are scheduled ones with no feed due. */
	private function given(): void
	{
		config_set_path('installedpackages/pfblockerngblacklist', ['blacklist_enable' => 'Enable', 'blacklist_selected' => 'ut1',
			'blacklist_freq' => 'EveryDay', 'blacklist_logging' => 'disabled_log',
			'item' => [['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.test/ut1.tar.gz', 'size' => '1', 'selected' => 'adult']]]);
		$GLOBALS['pfb']['blconfig'] = config_get_path('installedpackages/pfblockerngblacklist');
		mkdir("{$this->dir}/ut1");
		symlink("{$this->dir}/ut1_adult", "{$this->dir}/ut1/ut1_adult");	// a list is read from the real ut1 folder, or from the temp folder itself
		$this->database('old-site.example');
		file_put_contents("{$this->dir}/Ads.source", "ads.example\n");
		config_set_path('installedpackages/pfblockerngdnsbl/config', [$this->feedGroup('Ads')]);
		$this->pass();
		$this->pass();
		$this->assertSame(['old-site.example', 'ads.example'], [$this->published('UT1_adult'), $this->published('Ads')], 'given: both lists are published');
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];
	}

	/** As the scheduled download leaves it. */
	private function database(string ...$names): void
	{
		file_put_contents("{$this->dir}/ut1_adult", implode("\n", $names) . "\n");
		touch("{$this->dir}/ut1/ut1.update");
	}

	/** The names of the feed in the lists that the resolver reads. */
	private function published(string $name): string
	{
		$manifest = json_decode((string) @file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		foreach ($manifest['feeds'] ?? [] as $feed) {
			if (($feed['feed'] ?? '') === $name) {
				preg_match_all('/[a-z-]+\.example/', (string) file_get_contents("{$this->dir}/{$feed['raw']}"), $m);
				return implode(',', array_unique($m[0]));
			}
		}
		return 'not in the manifest';
	}

	private function assertNoMark(): void
	{
		$this->assertFileDoesNotExist("{$this->dir}/ut1/ut1.update");
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsdir']}/UT1_adult.update");
	}

	public function testEachNewDatabaseIsReadByTheNextScheduledUpdate(): void
	{
		$this->given();
		file_put_contents("{$this->dir}/Ads.source", "newer-ads.example\n");

		foreach (['new-site.example', 'second-site.example'] as $name) {
			$this->database($name);
			$log = $this->pass('cron');
			$this->assertSame($name, $this->published('UT1_adult'), $log);
			$this->assertNoMark();
			$this->assertSame('ads.example', $this->published('Ads'), "a feed that is not due is not fetched\n{$log}");
		}
	}

	/** The mark that earlier scheduled Updates left behind. */
	public function testAMarkLeftByAnEarlierUpdateIsUsed(): void
	{
		$this->given();
		$this->database('new-site.example');
		rename("{$this->dir}/ut1/ut1.update", "{$GLOBALS['pfb']['dnsdir']}/UT1_adult.update");

		$log = $this->pass('cron');

		$this->assertSame('new-site.example', $this->published('UT1_adult'), $log);
		$this->assertNoMark();
	}

	public function testAScheduledUpdateWithoutANewDatabaseLeavesTheCategory(): void
	{
		$this->given();
		$manifest = $GLOBALS['pfb']['unbound_py_sources'];
		touch($manifest, 1000000000);

		$log = $this->pass('cron');

		$this->assertMatchesRegularExpression('/\[ UT1_adult \]\s+exists/', $log);
		clearstatcache();
		$this->assertSame(1000000000, filemtime($manifest), 'nothing is published again');
	}

	/** The provider's archive is downloaded again with the same content. */
	public function testADatabaseWithTheSameContentIsNotPublishedAgain(): void
	{
		$this->given();
		$this->database('old-site.example');
		$manifest = $GLOBALS['pfb']['unbound_py_sources'];
		touch($manifest, 1000000000);

		$log = $this->pass('cron');

		$this->assertMatchesRegularExpression('/\[ UT1_adult \]\s+unchanged after normalization/', $log);
		$this->assertNoMark();
		clearstatcache();
		$this->assertSame(1000000000, filemtime($manifest), 'nothing is published again');
	}

	/** The whole way with Category as the only DNSBL source: the tick downloads the database, and the Update it starts reads it. */
	public function testTheTickThatDownloadsADatabasePublishesIt(): void
	{
		$this->given();
		unset($GLOBALS['pfb']['scheduled_runtime_cron'], $GLOBALS['pfb']['scheduled_selected_ids']);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$this->pass();
		pfb_clear_pending_changes();
		$slot = new DateTimeImmutable('-15 minutes', new DateTimeZone(date_default_timezone_get()));
		foreach (['skipfeed' => '0', 'pfb_scheduled_feed_updates' => 'on', 'pfb_schedule_weekday' => $slot->format('N'),
			'pfb_schedule_hour' => $slot->format('G'), 'pfb_schedule_minute' => (string) (intdiv((int) $slot->format('i'), 15) * 15)] as $key => $value) {
			config_set_path("installedpackages/pfblockerng/config/0/{$key}", $value);
		}
		$jobs = [];

		pfblockerng_tick([], static fn () => NULL, NULL, 5.0, NULL, NULL, 5.0, function (string $job) use (&$jobs): bool {
			$jobs[] = $job;
			if ($job === 'bl') {
				$this->database('new-site.example');
			}
			return TRUE;
		});

		$this->assertContains('bl', $jobs, 'given: the download is due');
		$this->assertSame('new-site.example', $this->published('UT1_adult'), (string) @file_get_contents($GLOBALS['pfb']['log']));
		$this->assertNoMark();
	}

	/** The folder of the lists and the database are gone, and the download of the database fails: the addresses of the category stay blocked. */
	public function testACategoryWhoseDatabaseCannotBeDownloadedKeepsItsAddresses(): void
	{
		PfbConfig::write('ip/suppression', '');
		PfbConfig::writeSystem('dnsbl/action', 'Deny_Both');
		PfbConfig::writeSystem('dnsbl/aliaslog', 'enabled');
		$this->given();
		unset($GLOBALS['pfb']['scheduled_runtime_cron'], $GLOBALS['pfb']['scheduled_selected_ids']);
		$this->database('old-site.example', '45.33.32.156');
		$this->pass();
		$table = "{$GLOBALS['pfb']['aliasdir']}/pfB_DNSBLIP_v4.txt";
		$this->assertSame("45.33.32.156\n", file_get_contents($table), 'given: the address is blocked');
		file_put_contents("{$this->dir}/bin/php.sh", "#!/bin/sh\nprintf '\\tUT1 ... Failed\\n'\n");
		chmod("{$this->dir}/bin/php.sh", 0755);
		$GLOBALS['pfb']['php'] = "{$this->dir}/bin/php.sh";
		array_map('unlink', glob("{$this->dir}/ut1/*") ?: []);
		array_map('unlink', glob("{$GLOBALS['pfb']['dnsdir']}/UT1_adult*") ?: []);

		$log = $this->pass();

		$this->assertStringContainsString('UT1 ... Failed', $log, 'given: the download fails');
		$this->assertStringNotContainsString('[ UT1_adult ]', $log, 'given: the category is not read');
		$this->assertSame("45.33.32.156\n", file_get_contents($table), $log);
	}
}
