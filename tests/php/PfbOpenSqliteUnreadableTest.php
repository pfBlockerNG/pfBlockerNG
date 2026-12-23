<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PfbNoPhpWarningTrait.php';

/**
 * pfb_open_sqlite() on a database file SQLite cannot read (#5603): every statement it runs fails. A failed statement
 * must be seen as failed: its SQLite error is written to error.log, the table re-creation that failed is not reported
 * as done, and the caller gets FALSE, not a handle to a database it cannot use. A database SQLite can read still opens.
 */
#[CoversFunction('pfb_open_sqlite')]
final class PfbOpenSqliteUnreadableTest extends TestCase
{
	use PfbNoPhpWarningTrait;

	private string $tmp;
	private array $savedPfb = [];
	private mixed $savedLogger = NULL;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->savedLogger = $GLOBALS['pfb_test_logger_calls'] ?? NULL;
		$GLOBALS['pfb_test_logger_calls'] = [];

		$this->tmp = sys_get_temp_dir() . '/pfb_open_sqlite_unreadable_' . uniqid('', true);
		mkdir($this->tmp, 0700, true);

		$GLOBALS['pfb'] = [
			'asn_cache'      => "{$this->tmp}/asn_cache.sqlite",
			'sqlite_timeout' => 2000,
			'errlog'         => "{$this->tmp}/error.log",
		];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		$GLOBALS['pfb_test_logger_calls'] = $this->savedLogger;
		foreach (glob("{$this->tmp}/*") ?: [] as $file) {
			@unlink($file);
		}
		@rmdir($this->tmp);
	}

	public function testADatabaseFileSqliteCannotReadIsReportedAsFailedAndNotOpened(): void
	{
		file_put_contents($GLOBALS['pfb']['asn_cache'], str_repeat("not a database\n", 512));

		// SQLite's own PHP warning for each failed statement is not what is checked here.
		set_error_handler(static fn (): bool => TRUE, E_WARNING);
		try {
			$result = pfb_open_sqlite(5, 'Test unreadable database');
		} finally {
			restore_error_handler();
		}

		$this->assertFalse($result, 'a database SQLite cannot read must not be handed to the caller as usable');
		$errlog = (string) @file_get_contents($GLOBALS['pfb']['errlog']);
		$this->assertStringContainsString('file is not a database', $errlog, "error.log must carry SQLite's own error, got: {$errlog}");
		foreach (['Failed to enable WAL (file is not a database)', 'Failed to validate database (file is not a database)', 'Database failure (file is not a database)'] as $step) {
			$this->assertStringContainsString("DNSBL_SQL: {$step} - Test unreadable database", $errlog, "each failed step must be logged with SQLite's error, got: {$errlog}");
		}
		foreach ($GLOBALS['pfb_test_logger_calls'] as $call) {
			$this->assertStringNotContainsString('completed', $call['message'], 'a re-creation that failed must not be reported as done');
		}
		$this->assertNotSame([], array_filter($GLOBALS['pfb_test_logger_calls'], static fn (array $c): bool => str_contains($c['message'], 'failed')),
			'the failed re-creation must be reported to the system log');
	}

	public function testADatabaseWhoseIntegrityCheckFailsIsReCreatedAndOpened(): void
	{
		$path = $GLOBALS['pfb']['asn_cache'];
		// An index that points at another index's pages: the rows still read, the integrity check fails.
		$defensive = ini_set('sqlite3.defensive', '0');
		try {
			$db = new SQLite3($path);
			$this->assertTrue($db->exec("CREATE TABLE asncache ( asn TEXT, host TEXT, timestamp TEXT ); INSERT INTO asncache VALUES ('a', 'h1', '1'), ('b', 'h2', '2');"
				. ' CREATE INDEX ix ON asncache(asn); CREATE TABLE other ( a TEXT ); INSERT INTO other VALUES (1); CREATE INDEX ix_other ON other(a);'));
			$root = $db->querySingle("SELECT rootpage FROM sqlite_master WHERE name = 'ix_other';");
			$this->assertTrue($db->exec('PRAGMA writable_schema = ON;'));
			$this->assertTrue($db->exec("UPDATE sqlite_master SET rootpage = {$root} WHERE name = 'ix';"), 'fixture: point the index at another index');
			$db->close();
		} finally {
			ini_set('sqlite3.defensive', (string) $defensive);
		}
		$check = new SQLite3($path);
		$this->assertNotSame('ok', $check->querySingle('PRAGMA integrity_check;'), 'fixture: the integrity check must fail');
		$check->close();

		$db = $this->assertNoPhpWarning(function () {
			return pfb_open_sqlite(5, 'Test recoverable database');
		});

		$this->assertInstanceOf(SQLite3::class, $db, 'a database whose table was re-created must open');
		$this->assertSame(0, $db->querySingle('SELECT count(*) FROM asncache;'), 'the table must be re-created empty');
		$db->close();
		$this->assertFileExists("{$path}.invalid", 'the corrupt database is kept beside it');
		$messages = array_column($GLOBALS['pfb_test_logger_calls'], 'message');
		$this->assertCount(1, $messages, 'one system log line: ' . implode(' | ', $messages));
		$this->assertStringContainsString('re-creation completed', $messages[0]);
	}

	public function testAJournalModeOtherThanWalIsLoggedAndTheDatabaseStillOpens(): void
	{
		$GLOBALS['pfb']['asn_cache'] = ':memory:'; // an in-memory database keeps journal mode "memory"

		$db = $this->assertNoPhpWarning(function () {
			return pfb_open_sqlite(5, 'Test memory database');
		});

		$this->assertInstanceOf(SQLite3::class, $db, 'a database with another journal mode must still open');
		$db->close();
		$this->assertStringContainsString('DNSBL_SQL: Failed to enable WAL (memory) - Test memory database', (string) @file_get_contents($GLOBALS['pfb']['errlog']));
	}

	public function testADatabaseSqliteCanReadStillOpensWithItsTable(): void
	{
		$db = $this->assertNoPhpWarning(function () {
			return pfb_open_sqlite(5, 'Test new database');
		});

		$this->assertInstanceOf(SQLite3::class, $db, 'a new database must open');
		$this->assertSame('asncache', $db->querySingle("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'asncache';"));
		$db->close();
		$this->assertSame('', (string) @file_get_contents($GLOBALS['pfb']['errlog']), 'a database that opens writes no error');
		$this->assertSame([], $GLOBALS['pfb_test_logger_calls'], 'a database that opens logs nothing to the system log');
	}
}
