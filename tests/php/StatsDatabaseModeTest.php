<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Statistics databases are mode 0600 once opened, on a new file and on one left at 0644 (issue #5364).
 * A path that is a symbolic link does not change the target file's mode; StatsDatabaseFilesTest has the DNSBL statistics,
 * which are not opened through one.
 */
#[CoversFunction('pfb_open_sqlite')]
final class StatsDatabaseModeTest extends TestCase
{
	private const PRIVATE_MODE = '0600';

	private const WORLD_MODE = '0644';

	private const LINK_TARGET_MODE = '0640';

	/** @var array<int, string> table number to the $pfb path pfb_open_sqlite() selects */
	private const PATH_KEY = [
		1 => 'dnsbl_info',
		6 => 'dnsbl_resolver',
		5 => 'asn_cache',
		7 => 'ip_cache',
	];

	/**
	 * One stored row each table keeps across a later open.
	 *
	 * @var array<int, array{create: string, insert: string, read: string, value: int|string}>
	 */
	private const ROW = [
		1 => [
			'create' => 'CREATE TABLE dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER )',
			'insert' => "INSERT INTO dnsbl ( groupname, timestamp, entries, counter ) VALUES ( 'Feed', 't', 1, 41 )",
			'read' => "SELECT counter FROM dnsbl WHERE groupname = 'Feed'",
			'value' => 41,
		],
		6 => [
			'create' => 'CREATE TABLE lastclear ( row INTEGER, lastipclear TEXT, lastdnsblclear TEXT )',
			'insert' => "INSERT INTO lastclear ( row, lastipclear, lastdnsblclear ) VALUES ( 0, 'ip-clear', 'dnsbl-clear' )",
			'read' => 'SELECT lastdnsblclear FROM lastclear WHERE row = 0',
			'value' => 'dnsbl-clear',
		],
		5 => [
			'create' => 'CREATE TABLE asncache ( asn TEXT, host TEXT, timestamp TEXT )',
			'insert' => "INSERT INTO asncache ( asn, host, timestamp ) VALUES ( '15169', 'example.test', 't' )",
			'read' => "SELECT asn FROM asncache WHERE host = 'example.test'",
			'value' => '15169',
		],
		7 => [
			'create' => 'CREATE TABLE ipcache ( host TEXT, q0 TEXT, q1 TEXT, geoip TEXT, resolved_host TEXT )',
			'insert' => "INSERT INTO ipcache ( host, q0, q1, geoip, resolved_host ) VALUES ( 'example.test', 'a', 'b', 'US', '203.0.113.5' )",
			'read' => "SELECT resolved_host FROM ipcache WHERE host = 'example.test'",
			'value' => '203.0.113.5',
		],
	];

	private string $dir;

	private int $previousUmask;

	/** @var array<string, mixed> */
	private array $savedPfb;

	/** @var list<SQLite3> */
	private array $handles = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_stats_mode_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700), 'expected a temp directory to be created');
		$paths = [];
		foreach (self::PATH_KEY as $table => $key) {
			$paths[$key] = $this->path($table);
		}
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], $paths, [
			'sqlite_timeout' => 2000,
			'errlog' => "{$this->dir}/error.log",
			'log' => "{$this->dir}/pfblockerng.log",
		]);
		$this->previousUmask = umask(0022);
	}

	protected function tearDown(): void
	{
		foreach ($this->handles as $handle) {
			pfb_close_sqlite($handle);
		}
		$this->handles = [];
		$GLOBALS['pfb'] = $this->savedPfb;
		umask($this->previousUmask);
		if (is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
	}

	/** @return array<string, array{int}> */
	public static function tables(): array
	{
		return [
			'dnsbl statistics' => [1],
			'resolver statistics' => [6],
			'ASN cache' => [5],
			'IP cache' => [7],
		];
	}

	/** @return array<string, array{int}> the databases in the package's own folder */
	public static function caches(): array
	{
		return array_filter(self::tables(), static fn (array $case): bool => $case[0] === 5 || $case[0] === 7);
	}

	#[DataProvider('tables')]
	public function testANewDatabaseAndItsJournalFilesArePrivate(int $table): void
	{
		// A new statistics database and its live -wal and -shm files are mode 0600.
		$this->open($table, 'new statistics database');
		$this->assertModes($this->files($table), self::PRIVATE_MODE);
		$this->assertUmaskUnchanged();
	}

	#[DataProvider('tables')]
	public function testAnExistingDatabaseAndItsJournalFilesBecomePrivateInPlace(int $table): void
	{
		// A 0644 database and its live -wal and -shm files become 0600 in place. The same files and the stored row stay.
		$path = $this->path($table);
		$row = self::ROW[$table];
		$holder = $this->track(new SQLite3($path));
		$this->assertSame('wal', strtolower((string) $holder->querySingle('PRAGMA journal_mode = WAL')), 'expected journal mode wal');
		$this->assertTrue($holder->exec($row['create']), 'expected the table to be created');
		$this->assertTrue($holder->exec($row['insert']), 'expected the row to be stored');
		$inodes = [];
		foreach ($this->files($table) as $file) {
			$this->assertTrue(chmod($file, 0644), "expected {$file} to be set to 0644");
			$actual = self::mode($file);
			$this->assertSame(
				self::WORLD_MODE,
				$actual,
				sprintf('%s: expected mode %s before the next open, actual %s', $file, self::WORLD_MODE, $actual)
			);
			clearstatcache(TRUE, $file);
			$inodes[$file] = fileinode($file);
		}

		$handle = $this->open($table, 'existing statistics database');
		$this->assertModes($this->files($table), self::PRIVATE_MODE);
		foreach ($inodes as $file => $inode) {
			clearstatcache(TRUE, $file);
			$actual = fileinode($file);
			$this->assertSame(
				$inode,
				$actual,
				sprintf('%s: expected inode %s, actual %s', $file, (string) $inode, (string) $actual)
			);
		}
		$kept = $handle->querySingle($row['read']);
		$this->assertSame(
			$row['value'],
			$kept,
			'expected the stored row ' . var_export($row['value'], TRUE) . ', actual ' . var_export($kept, TRUE)
		);
		$this->assertUmaskUnchanged();
	}

	#[DataProvider('caches')]
	public function testASymbolicLinkDatabasePathLeavesTheTargetModeAlone(int $table): void
	{
		// When the database path is a symbolic link, opening it leaves the target file's mode alone.
		$target = "{$this->dir}/target{$table}.sqlite";
		$row = self::ROW[$table];
		$holder = $this->track(new SQLite3($target));
		$this->assertTrue($holder->exec('PRAGMA journal_mode = WAL'), 'expected journal mode wal on the link target');
		$this->assertTrue($holder->exec($row['create']), 'expected the table to be created on the link target');
		$this->assertTrue($holder->exec($row['insert']), 'expected the row to be stored on the link target');
		$this->assertTrue(chmod($target, 0640), "expected {$target} to be set to 0640");
		$before = self::mode($target);
		$this->assertSame(
			self::LINK_TARGET_MODE,
			$before,
			sprintf('expected the link target mode %s before the open, actual %s', self::LINK_TARGET_MODE, $before)
		);
		$this->assertTrue(symlink($target, $this->path($table)), 'expected the database path to be a symbolic link');

		$this->open($table, 'statistics database through a symbolic link');
		$this->assertTrue(is_link($this->path($table)), 'expected the database path to stay a symbolic link');
		$after = self::mode($target);
		$this->assertSame($before, $after, sprintf('expected the link target mode %s, actual %s', $before, $after));
	}

	#[DataProvider('caches')]
	public function testTheModeIsLeftAloneWhenTheFileHasASecondName(int $table): void
	{
		$first = "{$this->dir}/first{$table}.sqlite";
		$holder = $this->track(new SQLite3($first));
		$this->assertTrue($holder->exec(self::ROW[$table]['create']));
		pfb_close_sqlite($holder);
		array_pop($this->handles);
		$this->assertTrue(chmod($first, 0644));
		$this->assertTrue(link($first, $this->path($table)));

		$this->open($table, 'statistics database with a second name');

		$this->assertSame(self::WORLD_MODE, self::mode($first));
	}

	#[DataProvider('tables')]
	public function testAnExistingDatabaseIsCorrectedBeforeAnythingWaitsForIt(int $table): void
	{
		// Every later step waits while the database is busy, so the mode at the first refusal shows what was done before them.
		$path = $this->path($table);
		$holder = $this->track(new SQLite3($path));
		$this->assertTrue($holder->exec(self::ROW[$table]['create']));
		$this->assertTrue(chmod($path, 0644));
		$this->assertTrue($holder->exec('BEGIN EXCLUSIVE'), 'expected the holder to lock the database');
		$GLOBALS['pfb']['sqlite_timeout'] = 1;
		$atRefusal = [];
		set_error_handler(static function (int $level, string $message) use ($path, &$atRefusal): bool {
			if (str_contains($message, 'database is locked')) {
				$atRefusal[] = self::mode($path);
			}
			return TRUE;
		});
		try {
			$handle = pfb_open_sqlite($table, 'busy statistics database');
		} finally {
			restore_error_handler();
		}
		if ($handle instanceof SQLite3) {
			$this->track($handle);
		}

		$this->assertNotSame([], $atRefusal, 'before: the database was not busy');
		$this->assertSame(self::PRIVATE_MODE, $atRefusal[0]);
	}

	private function path(int $table): string
	{
		return "{$this->dir}/table{$table}.sqlite";
	}

	/** @return list<string> */
	private function files(int $table): array
	{
		$path = $this->path($table);
		return [$path, "{$path}-wal", "{$path}-shm"];
	}

	private static function mode(string $path): string
	{
		clearstatcache(TRUE, $path);
		$perms = fileperms($path);
		if ($perms === FALSE) {
			return 'missing';
		}
		return sprintf('%04o', $perms & 0777);
	}

	/** @param list<string> $files */
	private function assertModes(array $files, string $expected): void
	{
		$actualParts = [];
		$wantedParts = [];
		foreach ($files as $file) {
			$this->assertFileExists($file, "expected {$file} while the database is open");
			$actualParts[] = basename($file) . '=' . self::mode($file);
			$wantedParts[] = basename($file) . '=' . $expected;
		}
		$this->assertSame(implode(', ', $wantedParts), implode(', ', $actualParts), "expected mode {$expected}");
	}

	private function assertUmaskUnchanged(): void
	{
		$actual = umask();
		$this->assertSame(0022, $actual, sprintf('expected umask 0022, actual %04o', $actual));
	}

	private function open(int $table, string $why): SQLite3
	{
		$handle = pfb_open_sqlite($table, $why);
		$this->assertInstanceOf(SQLite3::class, $handle, 'expected an open database, actual ' . get_debug_type($handle));
		return $this->track($handle);
	}

	private function track(SQLite3 $handle): SQLite3
	{
		$this->handles[] = $handle;
		return $handle;
	}
}
