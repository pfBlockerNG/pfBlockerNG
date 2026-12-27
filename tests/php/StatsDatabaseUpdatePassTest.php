<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * A full Update (sync_package_pfblockerng()) that cannot open the DNSBL statistics database. A database that is in use keeps
 * its place and its counts, and the next Update reads it. Only something that is no database file is taken away.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_stats_db_remove')]
final class StatsDatabaseUpdatePassTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private string $database;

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
		// Set here whatever an earlier test left: the shared settings are not always the ones of a fresh process.
		$GLOBALS['pfb']['dnsbl_info'] = "{$this->dir}/pfb_py_dnsbl.sqlite";
		$GLOBALS['pfb']['dnsbl_resolver'] = "{$this->dir}/pfb_py_resolver.sqlite";
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/pfb_dnsbl";
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*|{$this->dir}/lib) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		config_set_path('unbound/enable', '');
		foreach (['whitelist', 'tld_wildcard', 'tld_wildcard_blacklist', 'tld_wildcard_exclusion'] as $key) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", '');
		}
		foreach ([$GLOBALS['pfb']['dnsdir'], $GLOBALS['pfb']['dnsorigdir']] as $folder) {
			if (!is_dir($folder)) {
				mkdir($folder, 0755, TRUE);
			}
		}
		file_put_contents("{$GLOBALS['pfb']['dnsdir']}/Held.txt", "[\"d\",\"held.example\"]\n");
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'Probe', 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'disabled_log',
			'order' => 'default', 'filter_top1m' => '', 'custom' => '',
			'row' => [['format' => 'auto', 'state' => 'Hold', 'url' => "{$this->dir}/held-source.txt", 'header' => 'Held']],
		]]);
		file_put_contents("{$this->dir}/held-source.txt", "held.example\n");
		$this->database = $GLOBALS['pfb']['dnsbl_info'];
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], "{}\n");
	}

	protected function tearDown(): void
	{
		$GLOBALS['g']['varrun_path'] = $this->savedRun;
		$this->updatePassTearDown();
	}

	private function makeDatabase(): void
	{
		$db = new SQLite3($this->database);
		$this->assertTrue($db->exec("CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER); INSERT INTO dnsbl VALUES ('Upstream', 't', 0, 41)"));
		$db->close();
	}

	/** A process is stopped within a transaction that it has begun to write. */
	private function cutOffTransaction(): void
	{
		$code = '$d = new SQLite3($argv[1]); $d->exec("PRAGMA journal_mode = DELETE; PRAGMA cache_size = 2; BEGIN IMMEDIATE; UPDATE dnsbl SET counter = 999");'
			. ' for ($i = 0; $i < 3000; $i++) { $d->exec("INSERT INTO dnsbl VALUES (hex(randomblob(200)), \'\', 0, 0)"); } posix_kill(getmypid(), SIGKILL);';
		$process = proc_open([PHP_BINARY, '-r', $code, $this->database], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		$this->assertIsResource($process);
		proc_close($process);
		clearstatcache();
		$this->assertFileExists("{$this->database}-journal", 'fixture: a journal must be left');
	}

	private function pass(): string
	{
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		@sync_package_pfblockerng();
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, "the Update ran to its end\n{$log}");
		return $log;
	}

	private function counter(): mixed
	{
		$db = new SQLite3($this->database);
		$counter = $db->querySingle("SELECT counter FROM dnsbl WHERE groupname = 'Upstream'");
		$db->close();
		return $counter;
	}

	/** The transaction was cut off; the module undoes it when it opens the database next. */
	public function testADatabaseWithACutOffTransactionKeepsItsPlaceAndItsCounts(): void
	{
		$this->makeDatabase();
		$this->cutOffTransaction();
		$before = [md5_file($this->database), md5_file("{$this->database}-journal")];

		$log = $this->pass();

		$this->assertStringContainsString('Loading DNSBL Statistics... FAILED', $log);
		clearstatcache();
		$this->assertSame($before, [@md5_file($this->database), @md5_file("{$this->database}-journal")], 'expected both files as they were');
		$this->assertSame('accounting', @file_get_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload"), 'expected the lists to wait for the statistics');
		$this->assertTrue(pfb_pending_changes(), 'expected the next Update to try again');

		// The module has undone the transaction: the next Update saves the statistics, and nothing is held back.
		$this->assertSame(41, $this->counter(), 'expected the count from before the transaction');
		$log = $this->pass();
		$this->assertStringContainsString('Loading DNSBL Statistics... completed', $log);
		$this->assertFalse($GLOBALS['pfb']['dnsbl_accounting_failed']);
		$this->assertSame(41, $this->counter());
		$this->assertFileDoesNotExist("{$this->database}.invalid");
	}

	/** Also when nobody undoes it: after an hour the Update makes a new database and goes on. */
	public function testAnUpdateGoesOnOnceTheJournalIsOld(): void
	{
		$this->makeDatabase();
		$this->cutOffTransaction();
		$this->assertStringContainsString('FAILED', $this->pass());
		$this->assertTrue($GLOBALS['pfb']['dnsbl_accounting_failed']);
		$this->assertTrue(touch("{$this->database}-journal", time() - 3700));

		$log = $this->pass();

		$this->assertStringContainsString('Loading DNSBL Statistics... completed', $log);
		$this->assertFalse($GLOBALS['pfb']['dnsbl_accounting_failed']);
		$this->assertFileExists("{$this->database}.invalid.journal");
	}

	/** A list that is due: the feed has changed since its last download, and the check has marked it. */
	private function makeAListDue(): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/state', 'Enabled');
		file_put_contents("{$this->dir}/held-source.txt", "held.example\n");
		@unlink("{$GLOBALS['pfb']['dnsdir']}/Held.txt");
		$this->pass();
		$this->assertStringContainsString('held.example', $this->staged());
		$this->assertSame(1, $this->entries());
		file_put_contents("{$this->dir}/held-source.txt", "held.example\nnew.example\n");
		$this->assertTrue(touch("{$GLOBALS['pfb']['dnsdir']}/Held.update"));
	}

	private function staged(): string
	{
		return (string) @file_get_contents("{$GLOBALS['pfb']['dnsdir']}/Held.txt");
	}

	private function entries(): mixed
	{
		$db = new SQLite3($this->database);
		$entries = $db->querySingle("SELECT entries FROM dnsbl WHERE groupname = 'DNSBL_Probe'");
		$db->close();
		return $entries;
	}

	/** The refused database holds the lists back, not their download: a due list comes with the next Update, not with its next schedule. */
	public function testAListThatIsDueIsDownloadedAndWaitsForTheNextUpdate(): void
	{
		$this->makeDatabase();
		$this->makeAListDue();
		$this->cutOffTransaction();

		$log = $this->pass();

		$this->assertStringContainsString('Loading DNSBL Statistics... FAILED', $log);
		$this->assertStringContainsString('Downloading update', $log);
		$this->assertStringNotContainsString('Rebuilding', $log);
		$this->assertStringContainsString('new.example', $this->staged());
		$this->assertTrue($GLOBALS['pfb']['dnsbl_accounting_failed'], 'expected the lists to wait');
		$this->assertTrue(pfb_pending_changes());

		// The module undoes the transaction, and the counts are as they were.
		$this->assertSame(1, $this->entries());
		$this->assertSame(41, $this->counter());

		$log = $this->pass();
		$this->assertStringContainsString('Loading DNSBL Statistics... completed', $log);
		$this->assertStringContainsString('new.example', $this->staged());
		$this->assertStringContainsString('new.example', $this->published(), 'expected the resolver\'s lists to have it without another schedule');
		$this->assertFalse($GLOBALS['pfb']['dnsbl_accounting_failed']);
		$this->assertSame(41, $this->counter());
	}

	/** The groups were not read, so nothing may be saved over them in this Update, also when the database opens again halfway. */
	public function testNothingIsSavedInAnUpdateThatCouldNotReadTheGroups(): void
	{
		$this->makeDatabase();
		$this->makeAListDue();
		$this->cutOffTransaction();
		$this->pass();
		$this->assertSame(1, $this->entries(), 'the database opens again');

		$this->assertFalse(dnsbl_save_stats(), 'expected this Update to save nothing');

		$this->assertSame(1, $this->entries());
		$this->assertSame(41, $this->counter());
		$this->pass();
		$this->assertTrue(dnsbl_save_stats(), 'expected the next Update to save again');
		$this->assertNotSame(0, $this->entries());
	}

	/** Without a manifest the lists are built again from their last download, whatever the database does. */
	public function testAMissingManifestStillBuildsTheListsAgain(): void
	{
		$this->makeDatabase();
		$this->makeAListDue();
		$this->cutOffTransaction();
		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));

		$log = $this->pass();

		$this->assertStringContainsString('Loading DNSBL Statistics... FAILED', $log);
		$this->assertStringContainsString('Rebuilding', $log);
		$this->assertTrue($GLOBALS['pfb']['dnsbl_accounting_failed']);
		$this->assertSame(1, $this->entries());
	}

	/** The lists the manifest names. */
	private function published(): string
	{
		$content = '';
		$manifest = json_decode((string) @file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		foreach (is_array($manifest['feeds'] ?? NULL) ? $manifest['feeds'] : [] as $feed) {
			foreach (array_filter($feed, 'is_string') as $value) {
				foreach ([$value, "{$this->dir}/{$value}", $this->dir . '/' . basename($value)] as $file) {
					$content .= is_file($file) ? (string) file_get_contents($file) : '';
				}
			}
		}
		return $content;
	}

	/** What has the name but is no database file is taken away, and the Update makes a database. */
	public function testALinkWithTheNameOfTheDatabaseIsNotKept(): void
	{
		$other = "{$this->dir}/elsewhere";
		file_put_contents($other, 'another file');
		$this->assertTrue(symlink($other, $this->database));

		$this->pass();

		$this->assertSame('another file', file_get_contents($other));
		$this->assertFalse(is_link($this->database), 'expected the link to go');
		$this->assertSame('SQLite format 3', substr((string) file_get_contents($this->database), 0, 15));
	}
}
