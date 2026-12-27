<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * The DNSBL statistics databases are opened only as plain files with one name, a new one is made complete before anything uses
 * it, and a damaged or half-made one is replaced. Every statement works on the file, not on the connection's own memory.
 */
#[CoversFunction('pfb_open_sqlite')]
#[CoversFunction('pfb_stats_db_attach')]
#[CoversFunction('pfb_stats_db_create')]
#[CoversFunction('pfb_stats_db_new_file')]
#[CoversFunction('pfb_stats_db_remove')]
#[CoversFunction('pfb_stats_db_set_aside')]
#[CoversFunction('pfb_stats_db_purge')]
#[CoversFunction('pfb_stats_db_has_table')]
#[CoversFunction('pfb_metrics_sqlite_snapshot')]
#[CoversFunction('pfb_metrics_client_reconcile')]
final class StatsDatabaseFilesTest extends TestCase
{
	private const OTHER = "another file\n";

	private string $dir;

	private int $previousUmask;

	/** @var array<string, mixed> */
	private array $savedPfb;

	/** @var array<string, mixed> */
	private array $savedG;

	private mixed $savedLogger;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->savedG = $GLOBALS['g'];
		$this->savedLogger = $GLOBALS['pfb_test_logger_calls'] ?? NULL;
		$GLOBALS['pfb_test_logger_calls'] = [];
		$this->dir = sys_get_temp_dir() . '/pfb_stats_files_' . bin2hex(random_bytes(6));
		foreach (['', '/unbound', '/run', '/old'] as $folder) {
			$this->assertTrue(mkdir($this->dir . $folder, 0700));
		}
		$GLOBALS['g']['varrun_path'] = "{$this->dir}/run";
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'dnsbl_info' => "{$this->dir}/unbound/pfb_py_dnsbl.sqlite",
			'dnsbl_resolver' => "{$this->dir}/unbound/pfb_py_resolver.sqlite",
			'metrics_detail_capped' => "{$this->dir}/capped",
			'sqlite_timeout' => 2000,
			'errlog' => "{$this->dir}/error.log",
			'log' => "{$this->dir}/pfblockerng.log",
		]);
		$this->previousUmask = umask(0022);
	}

	protected function tearDown(): void
	{
		umask($this->previousUmask);
		$GLOBALS['pfb'] = $this->savedPfb;
		$GLOBALS['g'] = $this->savedG;
		$GLOBALS['pfb_test_logger_calls'] = $this->savedLogger;
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	/** @return array<string, array{int, string}> the table number and its database */
	public static function databases(): array
	{
		return array_map(static fn (array $case): array => [$case[0], $case[1]], self::tables());
	}

	/** @return array<string, array{int, string, string}> */
	public static function sideFiles(): array
	{
		$cases = [];
		foreach (self::databases() as $name => [$table, $key]) {
			foreach (['-wal', '-shm', '-journal'] as $suffix) {
				$cases["{$name} {$suffix}"] = [$table, $key, $suffix];
			}
		}
		return $cases;
	}

	#[DataProvider('databases')]
	public function testALinkToAFileThatDoesNotExistMakesNoFile(int $table, string $key): void
	{
		$path = $GLOBALS['pfb'][$key];
		$target = "{$this->dir}/elsewhere";
		$this->assertTrue(symlink($target, $path));

		$this->assertRefused($table);

		$this->assertFalse(file_exists($target), 'expected no file where the link points');
		$this->assertTrue(is_link($path), 'expected the link to stay');
	}

	#[DataProvider('databases')]
	public function testALinkToAnotherDatabaseLeavesThatDatabaseAsItIs(int $table, string $key): void
	{
		$target = $this->database("{$this->dir}/elsewhere");
		$this->assertTrue(symlink($target, $GLOBALS['pfb'][$key]));
		$before = $this->fingerprint($target);

		$this->assertRefused($table);

		$this->assertSame($before, $this->fingerprint($target));
	}

	#[DataProvider('databases')]
	public function testADatabaseWithASecondNameIsNotOpened(int $table, string $key): void
	{
		$other = $this->database("{$this->dir}/elsewhere");
		$this->assertTrue(link($other, $GLOBALS['pfb'][$key]));
		$before = $this->fingerprint($other);

		$this->assertRefused($table);

		$this->assertSame($before, $this->fingerprint($other));
	}

	#[DataProvider('sideFiles')]
	public function testASecondNameBesideTheDatabaseLeavesTheOtherFileAsItIs(int $table, string $key, string $suffix): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$other = $this->otherFile();
		$this->assertTrue(link($other, $path . $suffix));

		$this->assertRefused($table);

		$this->assertSame(self::OTHER, file_get_contents($other));
		clearstatcache();
		$this->assertSame(2, stat($other)['nlink'], 'expected both names to stay');
	}

	#[DataProvider('sideFiles')]
	public function testALinkBesideTheDatabaseLeavesTheOtherFileAsItIs(int $table, string $key, string $suffix): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$other = $this->otherFile();
		$this->assertTrue(symlink($other, $path . $suffix));

		$this->assertRefused($table);

		$this->assertSame(self::OTHER, file_get_contents($other));
	}

	#[DataProvider('databases')]
	public function testAPipeIsNotOpened(int $table, string $key): void
	{
		$this->assertTrue(posix_mkfifo($GLOBALS['pfb'][$key], 0600));

		$this->assertRefused($table);

		$this->assertSame('fifo', filetype($GLOBALS['pfb'][$key]));
	}

	/** SQLite does not read a journal whose first byte is 0, or an empty one: nothing of the database was changed yet. */
	public static function journalsThatDoNotMatter(): array
	{
		$cases = [];
		foreach (['DELETE', 'WAL'] as $mode) {
			foreach (['zeroed', 'empty'] as $kind) {
				$cases["{$mode}, {$kind}"] = [$mode, $kind];
			}
		}
		return $cases;
	}

	#[DataProvider('journalsThatDoNotMatter')]
	public function testADatabaseOpensBesideAJournalSqliteDoesNotRead(string $mode, string $kind): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path, FALSE);
		$journal = (string) file_get_contents("{$path}-journal");
		$this->assertSame("\0", $journal[0], 'fixture: the first byte must be 0');
		if ($kind === 'empty') {
			$journal = '';
		}
		if ($mode === 'WAL') {
			unlink("{$path}-journal");
			$db = new SQLite3($path);
			$this->assertSame('wal', $db->querySingle('PRAGMA journal_mode = WAL'));
			$db->close();
		}
		file_put_contents("{$path}-journal", $journal);
		$inode = fileinode($path);

		foreach (['first', 'second'] as $which) {
			$handle = pfb_open_sqlite(1, $which);
			$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
			$this->assertSame('ok', $handle->querySingle('PRAGMA integrity_check'));
			$this->assertSame(7, $handle->querySingle('SELECT n FROM kept'));
			$handle->close();
		}

		clearstatcache();
		$this->assertSame($inode, fileinode($path));
		$this->assertFileDoesNotExist("{$path}.invalid");
		$this->assertSame('', $this->errors());
	}

	/** The module undoes the transaction at its next access. Until then the database is in use, and nothing is changed. */
	#[DataProvider('databases')]
	public function testADatabaseWithTheJournalOfACutOffTransactionIsLeftToTheModule(int $table, string $key): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$this->interruptedTransaction($path);
		$before = $this->names($path);
		$GLOBALS['pfb']['sqlite_timeout'] = 100;

		$this->assertRefused($table);

		$this->assertStringContainsString('-journal', $this->errors());
		$this->assertSame($before, $this->names($path));

		$module = new SQLite3($path); // any writer of the folder's user
		$this->assertSame(7, $module->querySingle('SELECT n FROM kept'));
		$module->close();
		$handle = pfb_open_sqlite($table, 'after the module');
		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$this->assertSame(7, $handle->querySingle('SELECT n FROM kept'));
		$handle->close();
	}

	/** The wait for such a journal is short, whatever the busy timeout is (100 seconds on a real system). */
	public function testAPageDoesNotWaitTheBusyTimeoutForACutOffTransaction(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$before = $this->names($path);

		$this->assertSame("refused\n", $this->page(100000));

		$this->assertSame($before, $this->names($path));
	}

	/** A journal that nobody has touched for an hour is one the module cannot use. In rollback mode the two kept files are complete together. */
	#[DataProvider('databases')]
	public function testADatabaseWhoseJournalNobodyTouchedForAnHourIsReplaced(int $table, string $key): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$this->interruptedTransaction($path);
		$this->assertTrue(touch("{$path}-journal", time() - 3700));
		$names = $this->names($path);

		$handle = pfb_open_sqlite($table, 'left for an hour');

		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$this->assertSame('ok', $handle->querySingle('PRAGMA integrity_check'));
		$this->assertFalse(@$handle->querySingle('SELECT n FROM kept'), 'expected a new database');
		$handle->close();
		$this->assertSame([$names[''], $names['-journal']], [md5_file("{$path}.invalid"), md5_file("{$path}.invalid.journal")]);
		$this->assertOnlyDatabaseNames();

		$again = "{$this->dir}/again";
		$this->assertTrue(rename("{$path}.invalid", $again) && rename("{$path}.invalid.journal", "{$again}-journal"));
		$db = new SQLite3($again);
		$this->assertSame('ok', $db->querySingle('PRAGMA integrity_check'));
		$this->assertSame([7, 0], [$db->querySingle('SELECT n FROM kept'), $db->querySingle('SELECT count(*) FROM a')]);
		$db->close();
	}

	/** A clock that was set back must not make a new journal old. */
	public function testAJournalFromTheFutureIsNotOld(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$this->assertTrue(touch("{$path}-journal", time() + 86400));
		$before = $this->names($path);
		$GLOBALS['pfb']['sqlite_timeout'] = 100;

		$this->assertRefused(1);

		$this->assertSame($before, $this->names($path));
	}

	public function testAnOldJournalWaitsForTheProcessThatMakesADatabase(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$this->assertTrue(touch("{$path}-journal", time() - 3700));
		$before = $this->names($path);
		$maker = $this->maker();
		$GLOBALS['pfb']['sqlite_timeout'] = 1;

		$this->assertRefused(1);

		$this->assertSame($before, $this->names($path));
		fclose($maker);
	}

	/** A long transaction of the module keeps its database and its journal, also when PHP gives up waiting. */
	public function testAWriterThatTakesLongerThanTheWaitLosesNothing(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$inode = fileinode($path);
		$writer = $this->writer($path, 1500000, 'IMMEDIATE; CREATE TABLE big (x)', TRUE);
		$this->assertNotSame("\0", file_get_contents("{$path}-journal", FALSE, NULL, 0, 1), 'fixture: a journal that is in use');
		$GLOBALS['pfb']['sqlite_timeout'] = 200;

		$this->assertRefused(1);

		$this->assertSame("saved\n", stream_get_contents($writer['pipes'][1]));
		proc_close($writer['process']);
		clearstatcache();
		$this->assertSame($inode, fileinode($path));
		$this->assertFileDoesNotExist("{$path}.invalid");
		$handle = pfb_open_sqlite(1, 'after the writer');
		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$this->assertSame(8, $handle->querySingle('SELECT n FROM kept'));
		$handle->close();
	}

	/** A slow transaction that has written nothing yet is waited for like any busy database. */
	#[TestWith(['IMMEDIATE'])]
	#[TestWith(['EXCLUSIVE'])]
	public function testATransactionThatTakesLongIsWaitedFor(string $kind): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$inode = fileinode($path);
		$GLOBALS['pfb']['sqlite_timeout'] = 60000;
		$writer = $this->writer($path, 6500000, $kind);

		$handle = @pfb_open_sqlite(1, 'slow transaction');

		$this->assertSame("saved\n", stream_get_contents($writer['pipes'][1]));
		proc_close($writer['process']);
		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$this->assertSame(8, $handle->querySingle('SELECT n FROM kept'));
		$handle->close();
		clearstatcache();
		$this->assertSame($inode, fileinode($path));
		$this->assertFileDoesNotExist("{$path}.invalid");
	}

	/** The names are looked at before anything is read, the journal as well. */
	public function testAPipeWithAJournalBesideItIsNotOpened(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		$this->assertTrue(posix_mkfifo($path, 0600));
		file_put_contents("{$path}-journal", str_repeat("\x01", 600));

		$this->assertSame("refused\n", $this->page(100));

		$this->assertSame('fifo', filetype($path));
		$this->assertFileExists("{$path}-journal");
	}

	#[DataProvider('databases')]
	public function testASecondNameWithAJournalBesideItLeavesTheOtherFileAsItIs(int $table, string $key): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$db = new SQLite3($path);
		$this->assertSame('wal', $db->querySingle('PRAGMA journal_mode = WAL'));
		$db->close();
		$other = $this->otherFile();
		$this->assertTrue(link($other, "{$path}-shm"));
		file_put_contents("{$path}-journal", str_repeat("\0", 600));
		$GLOBALS['pfb']['sqlite_timeout'] = 100;

		$this->assertRefused($table);

		$this->assertSame(self::OTHER, file_get_contents($other));
		$this->assertFileExists($path);
		$this->assertFileDoesNotExist("{$path}.invalid");
	}

	/** The metrics only read: what they find stays as it is. */
	public function testAReaderLeavesADatabaseWithAJournalAsItIs(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$this->assertTrue(touch("{$path}-journal", time() - 3700));
		$before = $this->names($path);
		$GLOBALS['pfb']['sqlite_timeout'] = 100;

		$this->assertNull(pfb_metrics_sqlite_snapshot($path, 'SELECT n FROM kept', 'absent', 'SELECT 1'));

		$this->assertSame($before, $this->names($path));
	}

	public function testAReaderSkipsADatabaseThatIsJustBeingMade(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		touch($path);

		$this->assertNull(pfb_metrics_sqlite_snapshot($path, 'SELECT 1 AS one', 'absent', 'SELECT 1'));

		$this->assertSame([''], array_keys($this->names($path)));
		$this->assertSame(0, filesize($path));
	}

	/** The connection opens no file through a link, whatever a later statement asks for. */
	public function testTheConnectionItselfOpensNoLink(): void
	{
		$other = $this->database("{$this->dir}/elsewhere");
		$this->assertTrue(symlink($other, "{$this->dir}/linked"));
		$handle = pfb_open_sqlite(1, 'connection');
		$this->assertInstanceOf(SQLite3::class, $handle);

		$this->assertTrue($handle->exec("ATTACH '{$other}' AS plain"));
		$this->assertFalse(@$handle->exec("ATTACH '{$this->dir}/linked' AS linked"));
		$handle->close();
	}

	/** SQLite removes -wal and -shm when the last connection closes. Another process can look at them in that moment. */
	public function testManyPagesAtOnceOpenAHealthyDatabase(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$db = new SQLite3($path);
		$this->assertSame('wal', $db->querySingle('PRAGMA journal_mode = WAL'));
		$db->close();
		$settings = array_intersect_key($GLOBALS['pfb'], array_flip(['dnsbl_info', 'dnsbl_resolver', 'errlog', 'log']));
		$code = 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';'
			. '$GLOBALS["g"]["varrun_path"] = ' . var_export("{$this->dir}/run", TRUE) . ';'
			. '$GLOBALS["pfb"] = array_merge($GLOBALS["pfb"], ' . var_export($settings, TRUE) . ', ["sqlite_timeout" => 60000]);'
			. 'for ($i = 0; $i < 400; $i++) { $d = pfb_open_sqlite(1, "page"); echo $d ? "" : "refused\n"; if ($d) { $d->close(); } } echo "done\n";';
		$pages = [];
		for ($i = 0; $i < 8; $i++) {
			$page = proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
			$this->assertIsResource($page);
			$pages[] = [$page, $pipes[1]];
		}
		$output = '';
		foreach ($pages as [$page, $pipe]) {
			$output .= stream_get_contents($pipe);
			proc_close($page);
		}

		$this->assertSame(str_repeat("done\n", 8), $output);
		$this->assertSame('', $this->errors());
	}

	/** The setting is not lost on the way: it is written into the database that stays, or the caller is told. */
	public function testTheClientAddressSettingIsNotWrittenBesideAJournal(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		$this->interruptedTransaction($path);
		$before = [md5_file($path), md5_file("{$path}-journal")];
		$GLOBALS['pfb']['sqlite_timeout'] = 100;

		$error = pfb_metrics_client_reconcile(TRUE);

		$this->assertIsString($error);
		clearstatcache();
		$this->assertSame($before, [md5_file($path), @md5_file("{$path}-journal")]);
	}

	public function testTheClientAddressSettingGoesIntoAFinishedDatabase(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		$other = "{$this->dir}/elsewhere";
		touch($other);
		$this->assertTrue(link($other, $path)); // what an interrupted creation leaves

		$this->assertNull(pfb_metrics_client_reconcile(TRUE));

		$this->assertSame('', file_get_contents($other), 'expected the found file to stay empty');
		$file = new SQLite3($path);
		$this->assertSame(1, $file->querySingle('SELECT client_ip FROM dns_metric_settings WHERE row = 0'));
		$file->close();
	}

	public function testTheClientAddressSettingWaitsForAnotherProcessThatMakesTheDatabase(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		touch($path);
		$maker = fopen("{$this->dir}/run/pfb_stats_db.lock", 'ce');
		$this->assertIsResource($maker);
		$this->assertTrue(flock($maker, LOCK_EX | LOCK_NB));
		$GLOBALS['pfb']['sqlite_timeout'] = 1;

		$this->assertIsString(pfb_metrics_client_reconcile(TRUE));

		clearstatcache();
		$this->assertSame(0, filesize($path));
		fclose($maker);
	}

	/** Only a file can be the journal of a running transaction; nothing waits for a folder to go away. */
	public function testAFolderWithTheNameOfTheJournalIsRefused(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->assertTrue(mkdir("{$path}-journal"));

		$this->assertRefused(1);

		$this->assertStringContainsString('-journal', $this->errors());
		$this->assertDirectoryExists("{$path}-journal");
	}

	#[DataProvider('databases')]
	public function testTheJournalOfARunningTransactionIsWaitedFor(int $table, string $key): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$GLOBALS['pfb']['sqlite_timeout'] = 30000;
		$writer = $this->writer($path, 300000);

		$handle = pfb_open_sqlite($table, 'running transaction');

		$this->assertSame("saved\n", stream_get_contents($writer['pipes'][1]));
		proc_close($writer['process']);
		$this->assertInstanceOf(SQLite3::class, $handle);
		$this->assertSame(8, $handle->querySingle('SELECT n FROM kept'));
		$handle->close();
	}

	#[DataProvider('databases')]
	public function testTheCopyOfADamagedDatabaseIsAFileOfItsOwn(int $table, string $key): void
	{
		$path = $GLOBALS['pfb'][$key];
		$this->damagedDatabase($path);
		$other = $this->otherFile();
		$this->assertTrue(symlink($other, "{$path}.invalid"));

		$handle = pfb_open_sqlite($table, 'damaged');

		$this->assertInstanceOf(SQLite3::class, $handle);
		$handle->close();
		$this->assertSame(self::OTHER, file_get_contents($other), 'expected the other file as it was');
		$this->assertSame('file', filetype("{$path}.invalid"));
		$this->assertSame('0600', sprintf('%04o', fileperms("{$path}.invalid") & 0777));
		$this->assertOnlyDatabaseNames();
		$kept = new SQLite3("{$path}.invalid", SQLITE3_OPEN_READONLY);
		$this->assertSame(2, $kept->querySingle('SELECT count(*) FROM t NOT INDEXED'), 'expected the damaged content');
		$kept->close();
	}

	#[DataProvider('databases')]
	public function testAFolderWithTheNameOfTheKeptCopyMakesWay(int $table, string $key): void
	{
		$path = $GLOBALS['pfb'][$key];
		file_put_contents($path, str_repeat("not a database\n", 512));
		$this->assertTrue(mkdir("{$path}.invalid/inside", 0700, TRUE));

		$handle = @pfb_open_sqlite($table, 'unreadable');

		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$handle->close();
		$this->assertStringStartsWith('not a database', (string) @file_get_contents("{$path}.invalid"));
	}

	/** The table cannot even be made again in such a file. The first open says so, and the next one has a new database. */
	#[DataProvider('databases')]
	public function testADatabaseThatCannotBeRebuiltIsReplaced(int $table, string $key): void
	{
		$path = $GLOBALS['pfb'][$key];
		$spec = pfb_sqlite_table_spec($table);
		$column = $table === 1 ? 'counter' : 'row';
		$db = new SQLite3($path);
		$this->assertTrue($db->exec("{$spec['db_create']} BEGIN;"));
		for ($i = 0; $i < 2000; $i++) {
			$db->exec("INSERT INTO {$spec['db_table']} ({$column}) VALUES ({$i})");
		}
		$this->assertTrue($db->exec('COMMIT'));
		$this->assertSame(2, $db->querySingle("SELECT rootpage FROM sqlite_master WHERE name = '{$spec['db_table']}'"));
		$db->close();
		$file = fopen($path, 'r+');
		fseek($file, 4096);
		fwrite($file, str_repeat("\xff", 4096));
		fclose($file);

		$first = @pfb_open_sqlite($table, 'damaged page');
		if ($first instanceof SQLite3) {
			$first->close();
		}
		$second = @pfb_open_sqlite($table, 'the next open');

		$this->assertInstanceOf(SQLite3::class, $second, $this->errors());
		$this->assertSame(0, $second->querySingle("SELECT count(*) FROM {$spec['db_table']}"));
		$second->close();
		$this->assertFileExists("{$path}.invalid");
	}

	public function testACopyThatCannotBeNamedIsNotLeftBehind(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		$this->damagedDatabase($path);
		$this->assertTrue(mkdir("{$path}.invalid/kept", 0700, TRUE));

		$handle = pfb_open_sqlite(1, 'damaged');

		$this->assertInstanceOf(SQLite3::class, $handle);
		$handle->close();
		$this->assertOnlyDatabaseNames();
	}

	public function testOnlyAPlainFileIsCopied(): void
	{
		$other = $this->otherFile();
		$source = "{$this->dir}/source";
		$this->assertTrue(symlink($other, $source));
		$this->assertFalse(pfb_stats_db_new_file("{$this->dir}/unbound", $source), 'a link');
		unlink($source);
		$this->assertTrue(posix_mkfifo($source, 0600));
		$this->assertFalse(pfb_stats_db_new_file("{$this->dir}/unbound", $source), 'a pipe');
		$this->assertOnlyDatabaseNames();
	}

	/** The clean-up before a new database takes only what a creation left. */
	public function testACopyInTheMakingIsNotCleanedUp(): void
	{
		$from = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$copy = pfb_stats_db_new_file("{$this->dir}/unbound", $from, '.pfbinvalid_');
		$this->assertIsString($copy);
		$this->assertStringStartsWith('.pfbinvalid_', basename($copy));

		$left = "{$this->dir}/unbound/.pfbinvalid_left";
		file_put_contents($left, 'of a process that was stopped');
		$this->assertTrue(touch($left, time() - 3700));

		$this->assertTrue(pfb_stats_db_create($GLOBALS['pfb']['dnsbl_resolver']));

		$this->assertFileExists($copy);
		$this->assertFileDoesNotExist($left, 'expected the one that nobody has written to for an hour to go');
	}

	/** Without the settings nothing of the databases stays. */
	public function testTheRemovalOfThePackageTakesEverything(): void
	{
		foreach (['dnsbl_info', 'dnsbl_resolver'] as $key) {
			foreach (['', '-wal', '-shm', '-journal', '.invalid', '.invalid.journal'] as $suffix) {
				touch($GLOBALS['pfb'][$key] . $suffix);
			}
		}
		foreach (['.pfbstats_a', '.pfbinvalid_b'] as $left) {
			touch("{$this->dir}/unbound/{$left}");
		}
		touch("{$this->dir}/unbound/root.key");

		pfb_stats_db_purge();

		$this->assertSame(['root.key'], array_values(array_diff(scandir("{$this->dir}/unbound") ?: [], ['.', '..'])));
		$this->assertFileDoesNotExist("{$this->dir}/run/pfb_stats_db.lock");
		$removal = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertMatchesRegularExpression('/if \(\$pfb\[\'keep\'\] !== PfbToggle::On\) \{[^}]*pfb_stats_db_purge\(\);/', $removal, 'expected it only without the settings');
	}

	/** @return array<string, array{int, string, string}> */
	public static function unreadableDatabases(): array
	{
		$cases = [];
		foreach (self::databases() as $name => [$table, $key]) {
			$cases["{$name}: not a database"] = [$table, $key, 'not a database'];
			$cases["{$name}: a table list SQLite cannot read"] = [$table, $key, 'schema'];
		}
		return $cases;
	}

	#[DataProvider('unreadableDatabases')]
	public function testAFileThatSqliteCannotReadIsSetAsideAndReplaced(int $table, string $key, string $kind): void
	{
		$path = $GLOBALS['pfb'][$key];
		if ($kind === 'schema') {
			$this->withoutDefensive(function () use ($path): void {
				$db = new SQLite3($path);
				$this->assertTrue($db->exec("CREATE TABLE t (a); PRAGMA writable_schema = ON; UPDATE sqlite_master SET sql = 'CREATE nothing';"));
				$db->close();
			});
		} else {
			file_put_contents($path, str_repeat("not a database\n", 512));
		}
		$damaged = (string) file_get_contents($path);

		set_error_handler(static fn (): bool => TRUE, E_WARNING);
		try {
			$handle = pfb_open_sqlite($table, 'unreadable');
		} finally {
			restore_error_handler();
		}

		$this->assertInstanceOf(SQLite3::class, $handle, 'expected a new database, error.log: ' . $this->errors());
		$this->assertSame(0, $handle->querySingle('SELECT count(*) FROM ' . pfb_sqlite_table_spec($table)['db_table']));
		$handle->close();
		$this->assertSame($damaged, file_get_contents("{$path}.invalid"));
		$this->assertStringContainsString('unreadable', $this->errors());
	}

	/** The journal of the next transaction is not the one that was looked at. */
	public function testAJournalThatChangedSinceSetsNothingAside(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$this->assertTrue(touch("{$path}-journal", time() - 3700));
		$inode = fileinode($path);
		$journal = fileinode("{$path}-journal");
		$before = $this->names($path);

		$this->assertFalse(pfb_stats_db_set_aside($path, $inode, $journal + 1), 'another journal');
		$this->assertTrue(touch("{$path}-journal"));
		$this->assertFalse(pfb_stats_db_set_aside($path, $inode, $journal), 'the journal is in use again');
		$this->assertSame($before, $this->names($path));

		$this->assertTrue(touch("{$path}-journal", time() - 3700));
		$this->assertTrue(pfb_stats_db_set_aside($path, $inode, $journal));
		$this->assertSame(['', '.invalid', '.invalid.journal'], array_keys($this->names($path)));
	}

	/** Two processes can meet the same unreadable file; the second one must not set aside what the first one made since. */
	public function testOnlyTheFileThatCouldNotBeReadIsSetAside(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$inode = fileinode($path);
		file_put_contents("{$path}-wal", 'earlier');
		$before = $this->names($path);

		$this->assertFalse(pfb_stats_db_set_aside($path, $inode + 1));
		$this->assertSame($before, $this->names($path));

		$maker = $this->maker();
		$GLOBALS['pfb']['sqlite_timeout'] = 1;
		$this->assertFalse(pfb_stats_db_set_aside($path, $inode), 'expected no change while another process makes a database');
		$this->assertSame($before, $this->names($path));
		fclose($maker);

		$this->assertTrue(pfb_stats_db_set_aside($path, $inode));
		$this->assertSame(['' => md5(''), '.invalid' => $before['']], $this->names($path), 'expected an empty new database, and nothing of the earlier one beside it');
	}

	public function testADatabaseThatCannotBeRenamedStaysWithAllItsFiles(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		file_put_contents("{$path}-wal", 'earlier');
		file_put_contents("{$path}-journal", 'earlier journal');
		file_put_contents("{$path}.invalid.journal", 'of the one before');
		$before = $this->names($path);

		$this->assertFalse(pfb_stats_db_set_aside($path, (int) fileinode($path), NULL, ['rename' => static fn (): bool => FALSE]));

		$this->assertSame($before, $this->names($path));
		$this->assertSame([], glob("{$this->dir}/unbound/.pfb*"));
	}

	/** The journal belongs to the kept database, also when the new one is only made at the next open. */
	public function testTheJournalOfAKeptDatabaseIsKeptAtTheNextOpen(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$journal = md5_file("{$path}-journal");
		$this->assertFalse(pfb_stats_db_set_aside($path, (int) fileinode($path), NULL, ['link' => static fn (): bool => FALSE]));
		$this->assertSame(['-journal', '.invalid'], array_keys($this->names($path)));

		$handle = pfb_open_sqlite(1, 'the next open');

		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$handle->close();
		$this->assertSame($journal, @md5_file("{$path}.invalid.journal"));
	}

	/** The same when the process ended right after the new file had the name. */
	public function testTheJournalOfAKeptDatabaseIsKeptBesideAnUnfinishedOne(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$journal = md5_file("{$path}-journal");
		$this->assertTrue(rename($path, "{$path}.invalid") && touch($path));

		$handle = pfb_open_sqlite(1, 'the next open');

		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$handle->close();
		$this->assertSame($journal, @md5_file("{$path}.invalid.journal"));
	}

	/** A journal that is newer than the kept database is of another one. */
	public function testAJournalThatIsNewerThanTheKeptDatabaseIsNotTakenForItsOwn(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		$this->database("{$path}.invalid");
		file_put_contents("{$path}-journal", 'of another database');
		$this->assertTrue(touch("{$path}-journal", time() + 10));

		$handle = pfb_open_sqlite(1, 'new');

		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$handle->close();
		$this->assertSame(['', '.invalid'], array_keys($this->names($path)));
	}

	/** A copy of a damaged database has no journal; the one of an earlier copy does not belong to it. */
	public function testANewCopyTakesThePlaceOfAnEarlierOneAndItsJournal(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		$this->damagedDatabase($path);
		file_put_contents("{$path}.invalid", 'earlier');
		file_put_contents("{$path}.invalid.journal", 'of the earlier one');

		$handle = @pfb_open_sqlite(1, 'damaged');

		$this->assertInstanceOf(SQLite3::class, $handle);
		$handle->close();
		$this->assertStringStartsWith('SQLite format 3', (string) file_get_contents("{$path}.invalid"));
		$this->assertFileDoesNotExist("{$path}.invalid.journal");
	}

	/** One block event opens the databases five times. Only the first of them waits for a transaction that was cut off. */
	public function testTheNextOpensOfAProcessDoNotWaitForTheSameJournalAgain(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);

		// Fifteen waits of 5 seconds do not end before the deadline of page().
		$this->assertSame(str_repeat("refused\n", 15), $this->page(100000, 15));
	}

	/** A process that was refused a moment ago still replaces the database once the journal has become an old one. */
	public function testAProcessThatWasRefusedStillReplacesADatabaseWithAnOldJournal(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$this->interruptedTransaction($path);
		$GLOBALS['pfb']['sqlite_timeout'] = 100;
		$this->assertRefused(1);
		$this->assertRefused(1);
		$this->assertTrue(touch("{$path}-journal", time() - 3700));

		$handle = pfb_open_sqlite(1, 'an hour later');

		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$handle->close();
		$this->assertFileExists("{$path}.invalid.journal");
	}

	/** As soon as the name is free the module can make its database. Then the files beside it are the module's. */
	public function testADatabaseTheModuleMadeMeanwhileIsLeftAlone(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$earlier = md5_file($path);
		$module = static function (string $new, string $name): bool {
			file_put_contents($name, 'of the module');
			foreach (['-wal', '-shm', '-journal'] as $suffix) {
				file_put_contents($name . $suffix, "of the module {$suffix}");
			}
			return FALSE;
		};

		$this->assertTrue(pfb_stats_db_set_aside($path, (int) fileinode($path), NULL, ['link' => $module]));

		$this->assertSame(['' => md5('of the module'), '-journal' => md5('of the module -journal'), '-shm' => md5('of the module -shm'), '-wal' => md5('of the module -wal'),
			'.invalid' => $earlier], $this->names($path));
		$this->assertSame([], glob("{$this->dir}/unbound/.pfb*"));
	}

	/** For another reason than a taken name, the open fails and says why. The next one makes the database. */
	public function testANameThatCannotBeGivenLeavesTheDatabaseToTheNextOpen(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);

		$this->assertFalse(pfb_stats_db_set_aside($path, (int) fileinode($path), NULL, ['link' => static fn (): bool => FALSE]));

		$this->assertSame(['.invalid'], array_keys($this->names($path)));
		$this->assertSame([], glob("{$this->dir}/unbound/.pfb*"));
		$handle = pfb_open_sqlite(1, 'the next open');
		$this->assertInstanceOf(SQLite3::class, $handle, $this->errors());
		$handle->close();
	}

	/** While the new file gets its name, the earlier database is kept already and the files beside it are still there. */
	public function testTheFilesBesideTheDatabaseGoOnlyOnceTheNewOneHasTheName(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		file_put_contents("{$path}-wal", 'earlier');
		file_put_contents("{$path}-journal", 'earlier journal');
		$seen = NULL;
		$link = function (string $new, string $name) use (&$seen): bool {
			$seen = array_keys($this->names($name));
			return link($new, $name);
		};

		$this->assertTrue(pfb_stats_db_set_aside($path, (int) fileinode($path), NULL, ['link' => $link]));

		$this->assertSame(['-journal', '-wal', '.invalid'], $seen);
		$this->assertSame(['', '.invalid', '.invalid.journal'], array_keys($this->names($path)));
	}

	/** A name that an interrupted creation left: what lies beside it goes first, because the module can take the name as soon as it is free. */
	public function testLeftoversGoBeforeTheNameOfAnUnfinishedDatabase(): void
	{
		$path = $GLOBALS['pfb']['dnsbl_info'];
		touch($path);
		file_put_contents("{$path}-wal", 'earlier');
		$seen = NULL;
		$link = function (string $new, string $name) use (&$seen): bool {
			$seen = array_keys($this->names($name));
			return link($new, $name);
		};

		$this->assertTrue(pfb_stats_db_create($path, NULL, ['link' => $link]));

		$this->assertSame([], $seen);
		$this->assertSame([''], array_keys($this->names($path)));
	}

	/** The first PHP process that stopped between naming the empty file and handing it over leaves it like this. */
	#[DataProvider('databases')]
	public function testAnEmptyFileOfOursIsReplacedAndNotUsed(int $table, string $key): void
	{
		$path = $GLOBALS['pfb'][$key];
		$left = "{$this->dir}/unbound/.pfbstats_left";
		$other = "{$this->dir}/elsewhere";
		touch($other);
		$this->assertTrue(link($other, $path));
		$this->assertTrue(link($other, $left));

		$handle = pfb_open_sqlite($table, 'half made');

		$this->assertInstanceOf(SQLite3::class, $handle);
		$this->assertSame(0, $handle->querySingle('SELECT count(*) FROM ' . pfb_sqlite_table_spec($table)['db_table']));
		$handle->close();
		$this->assertSame('', file_get_contents($other), 'expected the found file to stay empty');
		clearstatcache();
		$this->assertNotSame(fileinode($other), fileinode($path), 'expected a new file at the name');
		$this->assertGreaterThan(0, filesize($path));
		$this->assertOnlyDatabaseNames();
	}

	/** @return array<string, array{int, string, bool}> */
	public static function whileAnotherProcessMakesADatabase(): array
	{
		$cases = [];
		foreach (self::databases() as $name => [$table, $key]) {
			$cases["{$name}: named, not handed over"] = [$table, $key, TRUE];
			$cases["{$name}: not named yet"] = [$table, $key, FALSE];
		}
		return $cases;
	}

	#[DataProvider('whileAnotherProcessMakesADatabase')]
	public function testOnlyOneProcessAtATimeMakesOrReplacesADatabase(int $table, string $key, bool $named): void
	{
		$path = $GLOBALS['pfb'][$key];
		$inode = NULL;
		if ($named) {
			touch($path);
			$inode = fileinode($path);
		}
		$maker = fopen("{$this->dir}/run/pfb_stats_db.lock", 'c');
		$this->assertIsResource($maker);
		$this->assertTrue(flock($maker, LOCK_EX | LOCK_NB));
		$GLOBALS['pfb']['sqlite_timeout'] = 1;

		$this->assertRefused($table);
		clearstatcache();
		$this->assertSame($inode, $named ? fileinode($path) : (file_exists($path) ? 'made' : NULL));
		if ($named) {
			$this->assertSame(0, filesize($path));
		}

		// The other process is done.
		flock($maker, LOCK_UN);
		fclose($maker);
		$GLOBALS['pfb']['sqlite_timeout'] = 2000;
		$handle = pfb_open_sqlite($table, 'after the other process');
		$this->assertInstanceOf(SQLite3::class, $handle);
		$handle->close();
	}

	/** @return array<string, array{int, string, bool}> */
	public static function whatTheOtherProcessHasDone(): array
	{
		return self::whileAnotherProcessMakesADatabase();
	}

	/** The second process waits, and then uses what the first one has made. */
	#[DataProvider('whatTheOtherProcessHasDone')]
	public function testTheDatabaseTheOtherProcessMadeIsUsed(int $table, string $key, bool $named): void
	{
		$path = $GLOBALS['pfb'][$key];
		if ($named) {
			touch($path);
		}
		$finished = $this->database("{$this->dir}/unbound/finished");
		$lock = "{$this->dir}/run/pfb_stats_db.lock";
		$maker = fopen($lock, 'ce'); // the second process must not inherit it
		$this->assertIsResource($maker);
		$this->assertTrue(flock($maker, LOCK_EX | LOCK_NB));
		$settings = array_intersect_key($GLOBALS['pfb'], array_flip(['dnsbl_info', 'dnsbl_resolver', 'errlog', 'log']));
		$code = 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';'
			. '$GLOBALS["g"]["varrun_path"] = ' . var_export("{$this->dir}/run", TRUE) . ';'
			. '$GLOBALS["pfb"] = array_merge($GLOBALS["pfb"], ' . var_export($settings, TRUE) . ', ["sqlite_timeout" => 30000]);'
			. "\$d = pfb_open_sqlite({$table}, 'second'); echo 'n=', \$d ? @\$d->querySingle('SELECT n FROM kept') : 'refused', \"\\n\";";
		$second = proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w'], 2 => ['file', "{$this->dir}/second.err", 'w']], $pipes);
		$this->assertIsResource($second);
		try {
			$pid = proc_get_status($second)['pid'];
			// It has the lock file open: it has looked at the name and waits its turn. The deadline only ends a stuck run.
			$deadline = hrtime(TRUE) + 60 * 1_000_000_000;
			while (!in_array($lock, array_map(static fn (string $fd): string => (string) @readlink($fd), glob("/proc/{$pid}/fd/*") ?: []), TRUE)) {
				if (!proc_get_status($second)['running']) {
					$this->fail('expected the second process to wait, output: ' . stream_get_contents($pipes[1]));
				}
				if (hrtime(TRUE) > $deadline) {
					proc_terminate($second, SIGKILL);
					$this->fail('STUCK/ENVIRONMENT: the second process never opened the lock file');
				}
				usleep(1000);
			}
			$this->assertTrue(rename($finished, $path));
			$inode = fileinode($path);
			flock($maker, LOCK_UN);
			$this->assertSame("n=7\n", stream_get_contents($pipes[1]), (string) file_get_contents("{$this->dir}/second.err"));
		} finally {
			fclose($maker);
			fclose($pipes[1]);
			proc_close($second);
		}
		clearstatcache();
		$this->assertSame($inode, fileinode($path), 'expected the file of the first process');
	}

	/** A database that is only busy is not damaged. */
	#[DataProvider('databases')]
	public function testABusyDatabaseIsNotSetAside(int $table, string $key): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$inode = fileinode($path);
		$writer = new SQLite3($path);
		$this->assertTrue($writer->exec('BEGIN EXCLUSIVE'));
		$GLOBALS['pfb']['sqlite_timeout'] = 1;

		$this->assertRefused($table);

		$writer->exec('COMMIT');
		$writer->close();
		clearstatcache();
		$this->assertSame($inode, fileinode($path));
		$this->assertFileDoesNotExist("{$path}.invalid");
	}

	/** A finished database never waits for the making of another one. */
	#[DataProvider('databases')]
	public function testAnExistingDatabaseOpensWhileAnotherOneIsMade(int $table, string $key): void
	{
		$this->database($GLOBALS['pfb'][$key]);
		$maker = fopen("{$this->dir}/run/pfb_stats_db.lock", 'c');
		$this->assertIsResource($maker);
		$this->assertTrue(flock($maker, LOCK_EX | LOCK_NB));
		$GLOBALS['pfb']['sqlite_timeout'] = 1;

		$handle = pfb_open_sqlite($table, 'existing');

		$this->assertInstanceOf(SQLite3::class, $handle);
		$this->assertSame(7, $handle->querySingle('SELECT n FROM kept'));
		$handle->close();
		fclose($maker);
	}

	#[DataProvider('databases')]
	public function testWhatIsLeftOfAnEarlierDatabaseDoesNotGetIntoANewOne(int $table, string $key): void
	{
		$path = $GLOBALS['pfb'][$key];
		$earlier = $this->database("{$this->dir}/elsewhere");
		$db = new SQLite3($earlier);
		$this->assertSame('wal', $db->querySingle('PRAGMA journal_mode = WAL'));
		$this->assertTrue($db->exec('UPDATE kept SET n = 9'));
		$this->assertTrue(copy("{$earlier}-wal", "{$path}-wal"));
		$this->assertTrue(copy("{$earlier}-shm", "{$path}-shm"));
		$db->close();
		file_put_contents("{$path}-journal", str_repeat("\xd9", 600));

		$handle = pfb_open_sqlite($table, 'new beside leftovers');

		$this->assertInstanceOf(SQLite3::class, $handle);
		$this->assertSame('ok', $handle->querySingle('PRAGMA integrity_check'));
		$this->assertFalse(@$handle->querySingle('SELECT n FROM kept'), 'expected none of the earlier tables');
		$handle->close();
		$this->assertFileDoesNotExist("{$path}-journal");
	}

	/** @return array<string, array{int, string, string}> */
	public static function tables(): array
	{
		return [
			'groups' => [1, 'dnsbl_info', 'dnsbl'],
			'last event' => [2, 'dnsbl_resolver', 'lastevent'],
			'queries' => [3, 'dnsbl_resolver', 'resolver'],
			'last clear times' => [6, 'dnsbl_resolver', 'lastclear'],
		];
	}

	#[DataProvider('tables')]
	public function testTheTableAndTheWriteAheadLogAreThoseOfTheFile(int $table, string $key, string $name): void
	{
		$path = $GLOBALS['pfb'][$key];
		foreach (['a new database', 'an existing one'] as $which) {
			$handle = pfb_open_sqlite($table, $which);
			$this->assertInstanceOf(SQLite3::class, $handle);
			$column = $name === 'dnsbl' ? 'counter' : 'row';
			$this->assertTrue($handle->exec("INSERT INTO {$name} ({$column}) VALUES (5)"));
			$this->assertFileExists("{$path}-wal", $which);
			$handle->close();
		}
		$this->assertOnlyDatabaseNames();
		$file = new SQLite3($path, SQLITE3_OPEN_READONLY);
		$this->assertSame(2, $file->querySingle("SELECT count(*) FROM {$name}"));
		$this->assertSame('wal', $file->querySingle('PRAGMA journal_mode'));
		$file->close();
		$this->assertSame('', $this->errors());
	}

	public function testAFolderReachedThroughALinkWorks(): void
	{
		$this->assertTrue(symlink("{$this->dir}/unbound", "{$this->dir}/linked"));
		$GLOBALS['pfb']['dnsbl_info'] = "{$this->dir}/linked/pfb_py_dnsbl.sqlite";

		foreach (['a new database', 'an existing one'] as $which) {
			$handle = pfb_open_sqlite(1, $which);
			$this->assertInstanceOf(SQLite3::class, $handle, $which);
			$handle->close();
		}
		$this->assertFileExists("{$this->dir}/unbound/pfb_py_dnsbl.sqlite");
	}

	public function testTheMetricsReadOnlyThePlainFile(): void
	{
		$other = $this->database("{$this->dir}/elsewhere");
		$sql = 'SELECT n FROM kept';
		$path = $GLOBALS['pfb']['dnsbl_info'];
		$this->assertTrue(symlink($other, $path));
		$this->assertNull(pfb_metrics_sqlite_snapshot($path, $sql, 'absent', $sql), 'a link');
		unlink($path);
		$this->assertTrue(link($other, $path));
		$this->assertNull(pfb_metrics_sqlite_snapshot($path, $sql, 'absent', $sql), 'a second name');
		unlink($path);

		$this->database($path);
		$this->assertSame(['aggregate' => [['n' => 7]], 'detail' => []], pfb_metrics_sqlite_snapshot($path, $sql, 'absent', $sql));
	}

	public function testTheClientAddressSettingChangesOnlyThePlainFile(): void
	{
		$other = $this->database("{$this->dir}/elsewhere");
		$before = $this->fingerprint($other);
		$this->assertTrue(symlink($other, $GLOBALS['pfb']['dnsbl_info']));

		$error = pfb_metrics_client_reconcile(FALSE);

		$this->assertSame($before, $this->fingerprint($other));
		$this->assertIsString($error);
		$this->assertStringContainsString('pfb_py_dnsbl.sqlite', $error);
	}

	/** @return array<string, array{string, string}> the very old file and the database made from it */
	public static function movedDatabases(): array
	{
		return ['groups' => ['dnsbl.sqlite', 'dnsbl_info'], 'last event' => ['dnsbl_levent.sqlite', 'dnsbl_resolver']];
	}

	#[DataProvider('movedDatabases')]
	public function testTheInstallerMovesAVeryOldDatabase(string $old, string $key): void
	{
		$this->database("{$this->dir}/old/{$old}");

		$this->assertTrue($this->runInstallerMove());

		$path = $GLOBALS['pfb'][$key];
		$this->assertOnlyDatabaseNames();
		$file = new SQLite3($path, SQLITE3_OPEN_READONLY);
		$this->assertSame(7, $file->querySingle('SELECT n FROM kept'));
		$file->close();
		$this->assertSame('0600', sprintf('%04o', fileperms($path) & 0777));
		$this->assertFileDoesNotExist("{$this->dir}/old/{$old}");
	}

	/** A -wal left beside the database is not part of the database the installer moves. */
	#[DataProvider('movedDatabases')]
	public function testTheInstallerLeavesOutWhatIsLeftOfAnotherDatabase(string $old, string $key): void
	{
		$this->database("{$this->dir}/old/{$old}");
		$earlier = $this->database("{$this->dir}/elsewhere");
		$db = new SQLite3($earlier);
		$this->assertSame('wal', $db->querySingle('PRAGMA journal_mode = WAL'));
		$this->assertTrue($db->exec('UPDATE kept SET n = 9'));
		$path = $GLOBALS['pfb'][$key];
		$this->assertTrue(copy("{$earlier}-wal", "{$path}-wal"));
		$db->close();

		$this->runInstallerMove();

		$file = new SQLite3($path);
		$this->assertSame(7, $file->querySingle('SELECT n FROM kept'));
		$file->close();
	}

	#[DataProvider('movedDatabases')]
	public function testTheInstallerKeepsWhatHasTheNameAlready(string $old, string $key): void
	{
		$this->database("{$this->dir}/old/{$old}");
		$other = "{$this->dir}/elsewhere";
		$this->assertTrue(symlink($other, $GLOBALS['pfb'][$key]));

		$this->runInstallerMove();

		$this->assertFalse(file_exists($other), 'expected no file where the link points');
		$this->assertTrue(is_link($GLOBALS['pfb'][$key]));
		$this->assertFileExists("{$this->dir}/old/{$old}", 'expected the old database to wait for the next installation');
	}

	#[DataProvider('movedDatabases')]
	public function testTheInstallerKeepsAVeryOldDatabaseItCouldNotMove(string $old, string $key): void
	{
		$this->database("{$this->dir}/old/{$old}");
		$maker = fopen("{$this->dir}/run/pfb_stats_db.lock", 'ce');
		$this->assertIsResource($maker);
		$this->assertTrue(flock($maker, LOCK_EX | LOCK_NB));
		$GLOBALS['pfb']['sqlite_timeout'] = 1;

		$this->runInstallerMove();
		$this->assertFileExists("{$this->dir}/old/{$old}");
		$this->assertFileDoesNotExist($GLOBALS['pfb'][$key]);

		fclose($maker);
		$GLOBALS['pfb']['sqlite_timeout'] = 2000;
		$this->runInstallerMove();
		$this->assertFileDoesNotExist("{$this->dir}/old/{$old}");
		$this->assertFileExists($GLOBALS['pfb'][$key]);
	}

	/** Once the module has its own database, the very old one is of no more use. */
	#[DataProvider('movedDatabases')]
	public function testTheInstallerDropsAVeryOldDatabaseThatHasASuccessor(string $old, string $key): void
	{
		$this->database("{$this->dir}/old/{$old}");
		$path = $this->database($GLOBALS['pfb'][$key]);
		$inode = fileinode($path);

		$this->assertFalse($this->runInstallerMove());

		clearstatcache();
		$this->assertSame($inode, fileinode($path));
		$this->assertFileDoesNotExist("{$this->dir}/old/{$old}");
	}

	public function testADatabaseIsRemovedOnlyWhileNoneIsMade(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$maker = fopen("{$this->dir}/run/pfb_stats_db.lock", 'c');
		$this->assertIsResource($maker);
		$this->assertTrue(flock($maker, LOCK_EX | LOCK_NB));
		$GLOBALS['pfb']['sqlite_timeout'] = 1;
		pfb_stats_db_remove($path);
		$this->assertFileExists($path, 'another process makes a database');
		$this->assertStringContainsString(basename($path), $this->errors(), 'expected a line that it stays');

		flock($maker, LOCK_UN);
		fclose($maker);
		touch("{$path}-wal");
		pfb_stats_db_remove($path);
		$this->assertSame([], glob("{$path}*"));
	}

	/** Without the name of the attached database a statement works on the connection's own, empty one, and nothing fails. */
	public function testEveryStatementThatNeedsItNamesTheDatabase(): void
	{
		$folder = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng';
		$main = php_strip_whitespace("{$folder}/pfblockerng.inc");
		$all = $main . php_strip_whitespace("{$folder}/pfblockerng_apply.inc") . php_strip_whitespace("{$folder}/pfblockerng_extra.inc")
			. php_strip_whitespace("{$folder}/pfblockerng_install.inc");
		foreach (glob(dirname(__DIR__, 2) . '/src/usr/local/www/{pfblockerng,widgets/widgets}/*.php', GLOB_BRACE) ?: [] as $page) {
			$all .= php_strip_whitespace($page);
		}
		$this->assertStringContainsString('dns_metric_totals', $all);

		$this->assertSame([], $this->found('/.{20}(?<!pfb\.)sqlite_(?:master|schema)/', $all), 'the list of tables');
		// The IP cache is opened as its own file, and its user_version with it.
		$this->assertSame(['PRAGMA table_info({$table})', 'PRAGMA user_version', 'PRAGMA user_version = {$id}'], $this->found('/PRAGMA (?!\{\$|pfb\.)[a-z_]+[^"\';]*(?=["\';])/', $all), 'a PRAGMA; table_info looks in every database');
		$this->assertSame(['DROP TABLE pfb_private_details'],
			$this->found('/(?:CREATE|DROP|ALTER) (?:UNIQUE )?(?:TABLE|INDEX|TRIGGER|VIEW)(?: IF (?:NOT )?EXISTS)?+ (?!pfb\.|\{\$)\w+/', $all), 'a table; that one is temporary');
		$this->assertSame(['new SQLite3($database', "new SQLite3(':memory:'"], $this->found('/new SQLite3\([^,)]*/', $all), 'an open');
		$this->assertSame(2, preg_match_all('/pfb_stats_db_attach\(\$path, SQLITE3_OPEN_READONLY,/', $main), 'the metrics only read');
		$this->assertStringContainsString("pfb_stats_db_new_file(dirname(\$database), \$database, '.pfbinvalid_')", $main);
		$this->assertSame([], $this->found('/(?<!l)ch(?:own|grp)\([^,]*(?:database|dnsbl_info|dnsbl_resolver).{0,20}/', $all), 'an owner');
		$this->assertSame([], $this->found('/unlink_if_exists\([^)]*dnsbl_(?:info|resolver)\'\]\}?"?\)/', $all), 'a removal');
	}

	/** The group comes before the owner, and both only once. */
	public function testTheOwnerOfANewDatabaseIsSetLast(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertSame(1, preg_match('/function pfb_stats_db_name\(.*?(?=function pfb_)/s', $source, $function));
		$group = strpos($function[0], 'lchgrp(');
		$owner = strpos($function[0], 'lchown(');
		$this->assertIsInt($group);
		$this->assertIsInt($owner);
		$this->assertLessThan($owner, $group);
		$this->assertSame(1, substr_count($function[0], 'lchown('));
	}

	/** @return list<string> */
	private function found(string $pattern, string $source): array
	{
		preg_match_all($pattern, $source, $found);
		$unique = array_values(array_unique($found[0]));
		sort($unique);
		return $unique;
	}

	private function assertRefused(int $table): void
	{
		$handle = @pfb_open_sqlite($table, 'must not open');
		if ($handle instanceof SQLite3) {
			$handle->close();
		}
		$this->assertFalse($handle, 'expected no handle, actual ' . get_debug_type($handle));
		$this->assertStringContainsString('must not open', $this->errors(), 'expected a line in error.log');
	}

	private function errors(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['errlog']);
	}

	/** Nothing but the databases and their own files is left in the folder. */
	private function assertOnlyDatabaseNames(): void
	{
		$extra = array_filter(
			array_diff(scandir("{$this->dir}/unbound") ?: [], ['.', '..']),
			static fn (string $name): bool => preg_match('/^pfb_py_(?:dnsbl|resolver)\.sqlite(?:\.invalid(?:\.journal)?)?$/', $name) !== 1
		);
		$this->assertSame([], array_values($extra));
	}

	private function otherFile(): string
	{
		$other = "{$this->dir}/other";
		file_put_contents($other, self::OTHER);
		return $other;
	}

	/** A small database with one row to recognise it. */
	private function database(string $path): string
	{
		$db = new SQLite3($path);
		$this->assertTrue($db->exec('CREATE TABLE kept (n INTEGER); INSERT INTO kept VALUES (7);'));
		$db->close();
		$this->assertTrue(chmod($path, 0600));
		return $path;
	}

	/** @return array{string, int, list<string>} */
	private function fingerprint(string $path): array
	{
		clearstatcache();
		return [(string) md5_file($path), fileperms($path) & 0777, glob("{$path}*") ?: []];
	}

	private function withoutDefensive(callable $step): void
	{
		$defensive = ini_set('sqlite3.defensive', '0');
		try {
			$step();
		} finally {
			ini_set('sqlite3.defensive', (string) $defensive);
		}
	}

	/** An index that points at another index's pages: the rows still read, the integrity check fails. */
	private function damagedDatabase(string $path): void
	{
		$this->withoutDefensive(function () use ($path): void {
			$db = new SQLite3($path);
			$this->assertTrue($db->exec("CREATE TABLE t (a TEXT, b TEXT); INSERT INTO t VALUES ('a', 'h1'), ('b', 'h2'); CREATE INDEX ix ON t(a);"
				. ' CREATE TABLE other (a TEXT); INSERT INTO other VALUES (1); CREATE INDEX ix_other ON other(a);'));
			$root = $db->querySingle("SELECT rootpage FROM sqlite_master WHERE name = 'ix_other'");
			$this->assertTrue($db->exec("PRAGMA writable_schema = ON; UPDATE sqlite_master SET rootpage = {$root} WHERE name = 'ix';"));
			$db->close();
		});
		$check = new SQLite3($path);
		$this->assertNotSame('ok', $check->querySingle('PRAGMA integrity_check'), 'fixture: the integrity check must fail');
		$check->close();
	}

	/** What a page of its own process gets. The deadline only ends a stuck run. */
	private function page(int $timeout, int $opens = 1): string
	{
		$settings = array_intersect_key($GLOBALS['pfb'], array_flip(['dnsbl_info', 'dnsbl_resolver', 'errlog', 'log']));
		$code = 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';'
			. '$GLOBALS["g"]["varrun_path"] = ' . var_export("{$this->dir}/run", TRUE) . ';'
			. '$GLOBALS["pfb"] = array_merge($GLOBALS["pfb"], ' . var_export($settings, TRUE) . ", ['sqlite_timeout' => {$timeout}]);"
			. '$out = ""; for ($i = 0; $i < ' . $opens . '; $i++) { $out .= @pfb_open_sqlite(1, "page") ? "opened\n" : "refused\n"; } echo $out;';
		$page = proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		$this->assertIsResource($page);
		$ready = [$pipes[1]];
		$none = NULL;
		if (stream_select($ready, $none, $none, 60) !== 1) {
			proc_terminate($page, SIGKILL);
			proc_close($page);
			$this->fail('the page still waits');
		}
		$output = (string) stream_get_contents($pipes[1]);
		proc_close($page);
		return $output;
	}

	/** @return array{process: resource, pipes: array<int, resource>} a process within a transaction, which it ends after $hold microseconds */
	private function writer(string $path, int $hold, string $kind = 'IMMEDIATE', bool $written = FALSE): array
	{
		// With $written the transaction is larger than the cache, and SQLite has begun to write it into the database.
		$code = '$d = new SQLite3($argv[1]); $d->exec("PRAGMA cache_size = " . ($argv[4] ? 2 : 2000) . "; BEGIN $argv[3]; UPDATE kept SET n = 8;");'
			. ' if ($argv[4]) { for ($i = 0; $i < 3000; $i++) { $d->exec("INSERT INTO big VALUES (hex(randomblob(200)))"); } }'
			. ' echo file_exists("$argv[1]-journal") ? "writing\n" : "no journal\n";'
			. ' fflush(STDOUT); usleep((int) $argv[2]); echo $d->exec("COMMIT") ? "saved\n" : $d->lastErrorMsg();';
		$process = proc_open([PHP_BINARY, '-r', $code, $path, (string) $hold, $kind, $written ? '1' : ''], [1 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		$this->assertSame("writing\n", fgets($pipes[1]));
		return ['process' => $process, 'pipes' => $pipes];
	}

	/** A process that ended within a transaction leaves its journal. With $written, parts of it are in the database already. */
	private function interruptedTransaction(string $path, bool $written = TRUE): void
	{
		$code = '$d = new SQLite3($argv[1]); $d->exec("CREATE TABLE IF NOT EXISTS kept (n INTEGER); CREATE TABLE a (x)");'
			. ' $d->exec("PRAGMA cache_size = " . ($argv[2] ? 2 : 2000) . "; BEGIN IMMEDIATE; UPDATE kept SET n = 99");'
			. ' if ($argv[2]) { for ($i = 0; $i < 3000; $i++) { $d->exec("INSERT INTO a VALUES (hex(randomblob(200)))"); } } posix_kill(getmypid(), SIGKILL);';
		$process = proc_open([PHP_BINARY, '-r', $code, $path, $written ? '1' : ''], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		$this->assertIsResource($process);
		proc_close($process);
		clearstatcache();
		$this->assertGreaterThan(512, (int) @filesize("{$path}-journal"), 'fixture: a journal must be left');
		$this->assertSame($written, file_get_contents("{$path}-journal", FALSE, NULL, 0, 1) !== "\0", 'fixture: the first byte of the journal');
	}

	/** @return array<string, string> what follows the name of the database => content */
	private function names(string $path): array
	{
		clearstatcache();
		$found = [];
		foreach (glob("{$path}*") ?: [] as $file) {
			$found[substr($file, strlen($path))] = is_file($file) ? (string) md5_file($file) : (string) filetype($file);
		}
		return $found;
	}

	/** @return resource the lock of a process that makes a database */
	private function maker()
	{
		$maker = fopen("{$this->dir}/run/pfb_stats_db.lock", 'ce');
		$this->assertIsResource($maker);
		$this->assertTrue(flock($maker, LOCK_EX | LOCK_NB));
		return $maker;
	}

	/** Runs the installer's own block, its folder rebased to the test's. Returns whether it asks for a restart. */
	private function runInstallerMove(): bool
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$start = strpos($source, '// Move dnsbl_levent.sqlite');
		$this->assertIsInt($start);
		$end = strpos($source, '/* Update unbound python files', $start);
		$this->assertIsInt($end);
		$block = str_replace('/var/db/pfblockerng', "{$this->dir}/old", substr($source, $start, $end - $start));
		return (static function (string $block): bool {
			global $pfb;
			$ufound = FALSE;
			eval($block);
			return $ufound;
		})($block);
	}
}
