<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Scenario: a full Update (sync_package_pfblockerng()) builds every list again from its last download, while the change check
 * has marked one feed ('.update'): its source has a newer version (issue #4090).
 *
 * The marked feed is downloaded and its new list published. The mark goes only then: with a failed download the old list and the
 * mark stay, and the next Update tries again. A feed without a mark is read from its last download, whatever its source holds now.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class PendingUpdateRebuildPassTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private const PARSE = ['scope' => 'both', 'force' => TRUE, 'trigger' => 'force'];

	private const UPDATE = ['scope' => 'both', 'force' => FALSE, 'trigger' => 'manual'];

	private mixed $savedRun;

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		$this->savedRun = $GLOBALS['g']['varrun_path'] ?? NULL;
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/" . basename($value);
			}
		}
		$GLOBALS['pfb']['dnsbl_info'] = "{$this->dir}/pfb_py_dnsbl.sqlite";
		$GLOBALS['pfb']['dnsbl_resolver'] = "{$this->dir}/pfb_py_resolver.sqlite";
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/pfb_dnsbl";
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		$GLOBALS['pfb']['dnsorigdir'] = "{$this->dir}/dnsblorig";
		$GLOBALS['pfb']['snapdir'] = "{$this->dir}/snap";
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
		mkdir($GLOBALS['pfb']['dnsorigdir'], 0755, TRUE);
		mkdir($GLOBALS['pfb']['snapdir'], 0755, TRUE);
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		config_set_path('unbound/enable', '');
		foreach (['whitelist', 'tld_wildcard', 'tld_wildcard_blacklist', 'tld_wildcard_exclusion'] as $key) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", '');
		}
	}

	protected function tearDown(): void
	{
		$GLOBALS['g']['varrun_path'] = $this->savedRun;
		$this->updatePassTearDown();
	}

	/** One Update. @param array<string, mixed> $request @return string its log */
	private function pass(array $request = self::UPDATE): string
	{
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng($request);
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, "the Update ran to its end\n{$log}");
		return $log;
	}

	/** Two DNSBL groups with a feed each, loaded; then both sources change and only the feed Marked gets a mark. */
	private function dnsblFeeds(): void
	{
		$groups = [];
		foreach (['Marked', 'Calm'] as $name) {
			$this->source($name, 'old');
			$groups[] = [
				'aliasname' => "Group{$name}", 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'disabled_log',
				'order' => 'default', 'filter_top1m' => '', 'custom' => '',
				'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => "{$this->dir}/{$name}.source", 'header' => $name]],
			];
		}
		config_set_path('installedpackages/pfblockerngdnsbl/config', $groups);
		$this->pass();
		$this->pass();
		$this->assertSame(['old.marked.example', 'old.calm.example'], [$this->published('Marked'), $this->published('Calm')], 'given: both lists are published');
		$this->source('Marked', 'new');
		$this->source('Calm', 'new');
		touch($this->mark());
	}

	private function source(string $name, string $age): void
	{
		file_put_contents("{$this->dir}/{$name}.source", "{$age}." . strtolower($name) . ".example\n");
	}

	private function mark(string $name = 'Marked'): string
	{
		return "{$GLOBALS['pfb']['dnsdir']}/{$name}.update";
	}

	/**
	 * The domains of the feed in the lists the resolver reads: those that the manifest names. With TOP1M on, publishing gives a
	 * file to root, which a test run cannot do: then the list that waits to be published counts.
	 */
	private function published(string $name): string
	{
		if (PfbConfig::read('dnsbl/top1m_enable') === PfbToggle::On) {
			return $this->domains("{$GLOBALS['pfb']['dnsdir']}/{$name}.txt");
		}
		$manifest = json_decode((string) @file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		foreach ($manifest['feeds'] ?? [] as $feed) {
			if (($feed['feed'] ?? '') === $name) {
				return $this->domains("{$this->dir}/{$feed['raw']}");
			}
		}
		return 'not in the manifest';
	}

	private function domains(string $file): string
	{
		preg_match_all('/[a-z.]+\.example/', (string) file_get_contents($file), $m);
		return implode(',', array_unique($m[0]));
	}

	/** @return int|null the domain count of the group in the statistics */
	private function counted(string $name): ?int
	{
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$count = $db->querySingle("SELECT entries FROM dnsbl WHERE groupname = 'DNSBL_Group{$name}'");
		$db->close();
		return $count === NULL ? NULL : (int) $count;
	}

	/** The TOP1M list has changed: the pass builds its whitelist and every DNSBL list again. */
	private function top1mChanged(): void
	{
		PfbConfig::write('dnsbl/top1m_enable', 'on');
		PfbConfig::write('dnsbl/top1m_inclusion', 'com');
		PfbConfig::write('dnsbl/top1m_count', '1000');
		file_put_contents("{$this->dir}/top-1m.csv", "1,popular.com\n");
		file_put_contents("{$this->dir}/top-1m.csv.zip.orig", 'baseline');
		touch("{$this->dir}/top-1m.update");
	}

	/** @return array<string, array{string, string}> what makes the pass build every DNSBL list again => its log line */
	public static function rebuilds(): array
	{
		return [
			'the TOP1M list changed'         => ['top1m', 'TOP1M changes found - Rebuilding!'],
			'the manifest is missing'        => ['manifest', 'Missing DNSBL stats and/or Unbound DNSBL files - Rebuilding'],
			'the statistics are missing'     => ['statistics', 'Missing DNSBL stats and/or Unbound DNSBL files - Rebuilding'],
			'the reload numbers differ'      => ['numbers', 'Missing DNSBL stats and/or Unbound DNSBL files - Rebuilding'],
			'Force: Parse'                   => ['parse', 'UPDATE PROCESS START'],
			'a list was removed'             => ['removed', 'DNSBL Changes found, Reloading'],
		];
	}

	/** One Update that builds every DNSBL list again. */
	private function rebuild(string $cause, string $line): string
	{
		match ($cause) {
			'top1m'      => $this->top1mChanged(),
			'manifest'   => unlink($GLOBALS['pfb']['unbound_py_sources']),
			'statistics' => unlink($GLOBALS['pfb']['dnsbl_info']),
			'numbers'    => file_put_contents("{$this->dir}/pfb_py_reload", "7\n") . file_put_contents("{$this->dir}/pfb_py_reload.applied", "6\n"),
			'removed'    => file_put_contents("{$GLOBALS['pfb']['dnsdir']}/Gone.txt", "[\"d\",\"gone.example\"]\n"),
			'parse'      => NULL,
		};
		$log = $this->pass($cause === 'parse' ? self::PARSE : self::UPDATE);
		$this->assertStringContainsString($line, $log, 'given: the cause of the rebuild');
		return $log;
	}

	#[DataProvider('rebuilds')]
	public function testARebuildDownloadsTheMarkedFeedAndReadsTheOtherFromItsLastDownload(string $cause, string $line): void
	{
		$this->dnsblFeeds();

		$log = $this->rebuild($cause, $line);

		$this->assertSame('new.marked.example', $this->published('Marked'), "the marked feed's new list is published\n{$log}");
		$this->assertFileDoesNotExist($this->mark(), 'the new list is in use: the mark goes');
		$this->assertSame('old.calm.example', $this->published('Calm'), "a feed without a mark is not fetched\n{$log}");
		$this->assertMatchesRegularExpression('/\[ Calm \]\s+Reload/', $log);
	}

	#[DataProvider('rebuilds')]
	public function testAFailedDownloadInARebuildKeepsTheOldListAndTheMark(string $cause, string $line): void
	{
		$this->dnsblFeeds();
		unlink("{$this->dir}/Marked.source");

		$log = $this->rebuild($cause, $line);

		$this->assertSame('old.marked.example', $this->published('Marked'), "the last good list stays\n{$log}");
		$this->assertFileExists($this->mark(), "the update still waits\n{$log}");
		$this->assertSame('old.calm.example', $this->published('Calm'));

		$this->source('Marked', 'new');
		PfbConfig::write('dnsbl/top1m_enable', '');
		$log = $this->pass();
		$this->assertSame('new.marked.example', $this->published('Marked'), "the next Update gets it\n{$log}");
		$this->assertFileDoesNotExist($this->mark());
	}

	/** The marked download turns out to hold what the list holds already; a rebuild still parses it, or its group has no count. */
	public function testARebuildParsesAMarkedFeedWithTheSameContent(): void
	{
		$this->dnsblFeeds();
		$this->source('Marked', 'old');

		$log = $this->rebuild('statistics', 'Rebuilding');

		$this->assertStringNotContainsString('unchanged after normalization', $log);
		$this->assertSame([1, 1], [$this->counted('Marked'), $this->counted('Calm')], $log);
		$this->assertSame('old.marked.example', $this->published('Marked'));
		$this->assertFileDoesNotExist($this->mark());
	}

	/** A Hold row is downloaded once: with nothing staged it is built from that download, marked or not. */
	public function testAHoldFeedWithNothingStagedIsNotFetched(): void
	{
		$this->dnsblFeeds();
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/state', 'Hold');
		self::clearStaging();

		$log = $this->rebuild('parse', 'UPDATE PROCESS START');

		$this->assertSame('old.marked.example', $this->published('Marked'), $log);
	}

	/** The Update that removes a list clears the whole staging folder. */
	public function testTheMarkOfARemovedFeedGoesWithItsList(): void
	{
		$this->dnsblFeeds();
		touch($this->mark('Gone'));

		$this->rebuild('removed', 'DNSBL Changes found, Reloading');

		$this->assertFileDoesNotExist($this->mark('Gone'));
	}

	private static function clearStaging(): void
	{
		array_map('unlink', glob("{$GLOBALS['pfb']['dnsdir']}/*.txt") ?: []);
	}

	/** @return array<string, array{callable(self): mixed}> what sends the marked feed to a build in an Update it is not due in */
	public static function notDue(): array
	{
		return [
			'every list is built again'       => [static fn (self $test) => $test->top1mChanged()],
			'the staging folder was cleared'  => [static fn (self $test) => file_put_contents("{$GLOBALS['pfb']['dnsdir']}/Gone.txt", "[\"d\",\"gone.example\"]\n")],
			'no list is staged'               => [static fn (self $test) => self::clearStaging()],
		];
	}

	/** A scheduled Update of other feeds: the mark says that the check of the marked feed was done and its download is still to come. */
	#[DataProvider('notDue')]
	public function testAMarkedFeedBuiltInAScheduledUpdateOfOtherFeedsIsDownloaded(callable $cause): void
	{
		$this->dnsblFeeds();
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];
		$cause($this);

		$log = $this->pass();

		$this->assertSame('new.marked.example', $this->published('Marked'), $log);
		$this->assertFileDoesNotExist($this->mark());
		$this->assertSame('old.calm.example', $this->published('Calm'), $log);
	}

	/** Two IPv4 feeds, loaded; then both sources change and only MarkedIp_v4 gets a mark. */
	private function ipFeeds(): void
	{
		$groups = [];
		foreach (['MarkedIp' => '198.51.100.1', 'CalmIp' => '203.0.113.1'] as $name => $address) {
			file_put_contents("{$this->dir}/{$name}.source.txt", "{$address}\n");
			$group = self::group("Group{$name}", 'Deny_Inbound');
			$group['custom'] = '';
			$group['row'] = [['format' => 'auto', 'state' => 'Enabled', 'url' => "{$this->dir}/{$name}.source.txt", 'header' => $name]];
			$groups[] = $group;
		}
		config_set_path('installedpackages/pfblockernglistsv4/config', $groups);
		PfbConfig::write('dnsbl/pfb_dnsbl', '');
		$this->pass();
		$this->pass();
		$this->assertSame(["198.51.100.1\n", "203.0.113.1\n"], [$this->table('MarkedIp'), $this->table('CalmIp')], 'given: both lists are built');
		file_put_contents("{$this->dir}/MarkedIp.source.txt", "198.51.100.2\n");
		file_put_contents("{$this->dir}/CalmIp.source.txt", "203.0.113.2\n");
		touch("{$GLOBALS['pfb']['denydir']}/MarkedIp_v4.update");
	}

	private function table(string $name): string
	{
		return (string) @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/pfB_Group{$name}_v4.txt");
	}

	public function testForceParseDownloadsAMarkedIpFeedAndReadsTheOtherFromItsLastDownload(): void
	{
		$this->ipFeeds();

		$log = $this->pass(self::PARSE);

		$this->assertSame("198.51.100.2\n", $this->table('MarkedIp'), $log);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['denydir']}/MarkedIp_v4.update");
		$this->assertSame("203.0.113.1\n", $this->table('CalmIp'), "a feed without a mark is not fetched\n{$log}");
	}

	public function testAMarkedIpFeedWithNothingStagedIsDownloadedInAScheduledUpdateOfOtherFeeds(): void
	{
		$this->ipFeeds();
		array_map('unlink', glob("{$GLOBALS['pfb']['denydir']}/*.txt") ?: []);
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];

		$log = $this->pass();

		$this->assertSame("198.51.100.2\n", $this->table('MarkedIp'), $log);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['denydir']}/MarkedIp_v4.update");
		$this->assertSame("203.0.113.1\n", $this->table('CalmIp'), $log);
	}

	public function testAFailedDownloadOfAMarkedIpFeedInForceParseKeepsTheOldListAndTheMark(): void
	{
		$this->ipFeeds();
		unlink("{$this->dir}/MarkedIp.source.txt");

		$log = $this->pass(self::PARSE);

		$this->assertSame("198.51.100.1\n", $this->table('MarkedIp'), $log);
		$this->assertFileExists("{$GLOBALS['pfb']['denydir']}/MarkedIp_v4.update", $log);

		file_put_contents("{$this->dir}/MarkedIp.source.txt", "198.51.100.2\n");
		$log = $this->pass();
		$this->assertSame("198.51.100.2\n", $this->table('MarkedIp'), "the next Update gets it\n{$log}");
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['denydir']}/MarkedIp_v4.update");
	}

	/** Force: Parse reads every list again, also a marked one whose download holds what the last one held. */
	public function testForceParseParsesAMarkedIpFeedWithTheSameContent(): void
	{
		$this->ipFeeds();
		file_put_contents("{$this->dir}/MarkedIp.source.txt", "198.51.100.1\n");

		$log = $this->pass(self::PARSE);

		$this->assertStringNotContainsString('unchanged after normalization', $log);
		$this->assertSame("198.51.100.1\n", $this->table('MarkedIp'));
	}
}
