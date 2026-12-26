<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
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
			foreach (['-wal', '-shm'] as $suffix) {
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

	/** SQLite would put the pages of such a journal into the database. */
	#[DataProvider('databases')]
	public function testAJournalLeftOfAnotherDatabaseChangesNothing(int $table, string $key): void
	{
		$path = $this->database($GLOBALS['pfb'][$key]);
		$this->interruptedTransaction("{$this->dir}/elsewhere");
		$this->assertTrue(copy("{$this->dir}/elsewhere-journal", "{$path}-journal"));
		$GLOBALS['pfb']['sqlite_timeout'] = 100;

		$handle = pfb_open_sqlite($table, 'old journal');

		$this->assertInstanceOf(SQLite3::class, $handle);
		$this->assertSame('ok', $handle->querySingle('PRAGMA integrity_check'));
		$this->assertSame(7, @$handle->querySingle('SELECT n FROM kept'));
		$handle->close();
		$this->assertFileDoesNotExist("{$path}-journal");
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
		$code = '$d = new SQLite3($argv[1]); $d->exec("BEGIN IMMEDIATE; UPDATE kept SET n = 8;"); echo file_exists("$argv[1]-journal") ? "writing\n" : "no journal\n";'
			. ' fflush(STDOUT); usleep(300000); echo $d->exec("COMMIT") ? "saved\n" : $d->lastErrorMsg();';
		$writer = proc_open([PHP_BINARY, '-r', $code, $path], [1 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($writer);
		$this->assertSame("writing\n", fgets($pipes[1]));

		$handle = pfb_open_sqlite($table, 'running transaction');

		$this->assertSame("saved\n", stream_get_contents($pipes[1]));
		proc_close($writer);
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

	/** Two processes can meet the same unreadable file; the second one must not set aside what the first one made since. */
	public function testOnlyTheFileThatCouldNotBeReadIsSetAside(): void
	{
		$path = $this->database($GLOBALS['pfb']['dnsbl_info']);
		$inode = fileinode($path);

		pfb_stats_db_set_aside($path, $inode + 1);
		$this->assertFileExists($path);
		$this->assertFileDoesNotExist("{$path}.invalid");

		pfb_stats_db_set_aside($path, $inode);
		$this->assertFileDoesNotExist($path);
		$this->assertFileExists("{$path}.invalid");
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

	/** SQLite puts the content of a -wal file into the database beside it. */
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
		$this->assertSame(['PRAGMA table_info({$table})'], $this->found('/PRAGMA (?!\{\$|pfb\.)[a-z_]+\S*(?=")/', $all), 'a PRAGMA; table_info looks in every database');
		$this->assertSame(['DROP TABLE pfb_private_details'],
			$this->found('/(?:CREATE|DROP|ALTER) (?:TABLE|INDEX|TRIGGER|VIEW)(?: IF (?:NOT )?EXISTS)?+ (?!pfb\.|\{\$)\w+/', $all), 'a table; that one is temporary');
		$this->assertSame(['new SQLite3($database', "new SQLite3(':memory:'"], $this->found('/new SQLite3\([^,)]*/', $all), 'an open');
		$this->assertSame([], $this->found('/(?<!l)ch(?:own|grp)\([^,]*(?:database|dnsbl_info|dnsbl_resolver).{0,20}/', $all), 'an owner');
		$this->assertSame([], $this->found('/unlink_if_exists\([^)]*dnsbl_(?:info|resolver)\'\]\}?"?\)/', $all), 'a removal');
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
			static fn (string $name): bool => preg_match('/^pfb_py_(?:dnsbl|resolver)\.sqlite(?:\.invalid)?$/', $name) !== 1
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

	/** A process that ended within a transaction leaves its journal. */
	private function interruptedTransaction(string $path): void
	{
		$code = '$d = new SQLite3($argv[1]); $d->exec("PRAGMA cache_size = 2; CREATE TABLE a (x); INSERT INTO a VALUES (1); BEGIN; UPDATE a SET x = 2;");'
			. ' for ($i = 0; $i < 3000; $i++) { $d->exec("INSERT INTO a VALUES (hex(randomblob(200)))"); } posix_kill(getmypid(), SIGKILL);';
		$process = proc_open([PHP_BINARY, '-r', $code, $path], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		$this->assertIsResource($process);
		proc_close($process);
		clearstatcache();
		$this->assertGreaterThan(512, (int) @filesize("{$path}-journal"), 'fixture: a journal must be left');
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
