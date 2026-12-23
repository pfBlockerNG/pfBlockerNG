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
		foreach ($GLOBALS['pfb_test_logger_calls'] as $call) {
			$this->assertStringNotContainsString('completed', $call['message'], 'a re-creation that failed must not be reported as done');
		}
		$this->assertNotSame([], array_filter($GLOBALS['pfb_test_logger_calls'], static fn (array $c): bool => str_contains($c['message'], 'failed')),
			'the failed re-creation must be reported to the system log');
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
