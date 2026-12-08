<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * pfb_open_sqlite()'s DB-corruption recovery path -- exercised against a
 * REAL SQLite3 database (issue #713 bug 10).
 *
 * On a failed `PRAGMA integrity_check`, pfb_open_sqlite() builds:
 *
 *   "DROP TABLE IF EXISTS {$db_table}; {$db_create}"
 *
 * wrapped in `BEGIN TRANSACTION; ... END TRANSACTION;` and runs it via
 * SQLite3::exec(). Without `IF EXISTS`, dropping a table that does not exist
 * (a freshly-created / never-populated database) makes SQLite3::exec() fail
 * and abort the whole transaction, so the CREATE TABLE never runs and the
 * table is never rebuilt.
 *
 * These tests build the exact recovery SQL pfb_open_sqlite() constructs
 * (using the real pfb_sqlite_table_spec() mapping for the CREATE half) and
 * run it against a real, empty SQLite3 database.
 */
final class SqliteCorruptRecoveryTest extends TestCase
{
	private function recoverySql(string $dropClause, string $dbCreate): string
	{
		// Mirrors pfb_open_sqlite(): $db_create = "DROP TABLE ...; {$db_create}";
		// then exec("BEGIN TRANSACTION;" . $db_create . "END TRANSACTION;").
		return 'BEGIN TRANSACTION;' . $dropClause . '; ' . $dbCreate . 'END TRANSACTION;';
	}

	private function ipcacheTableExists(SQLite3 $db): bool
	{
		$count = @$db->querySingle("SELECT COUNT(*) FROM ipcache");
		return $count !== FALSE;
	}

	public function testFixedRecoveryDropIfExistsRebuildsAbsentTable(): void
	{
		$spec = pfb_sqlite_table_spec(7);
		$db   = new SQLite3(':memory:');

		// Given: a brand-new database -- 'ipcache' has never existed.
		$this->assertFalse($this->ipcacheTableExists($db), 'expected ipcache to be absent before recovery');

		// When: the CURRENT (fixed) recovery statement runs.
		$sql    = $this->recoverySql("DROP TABLE IF EXISTS {$spec['db_table']}", $spec['db_create']);
		$result = @$db->exec($sql);

		// Then: it succeeds (no "no such table" abort) and the table is queryable.
		$this->assertTrue(
			$result,
			"expected DROP TABLE IF EXISTS recovery to succeed on an absent table, got: {$db->lastErrorMsg()}"
		);
		$this->assertTrue($this->ipcacheTableExists($db), 'expected ipcache to exist after recovery');
	}

	public function testOldBareDropTableAbortsRecoveryEvenWithCorrectName(): void
	{
		// Even with the correct db_table ('ipcache'),
		// a bare DROP TABLE (no IF EXISTS) on an absent table aborts the batch.
		$spec = pfb_sqlite_table_spec(7);
		$db   = new SQLite3(':memory:');

		$this->assertFalse($this->ipcacheTableExists($db), 'expected ipcache to be absent before recovery');

		$sql    = $this->recoverySql("DROP TABLE {$spec['db_table']}", $spec['db_create']);
		$result = @$db->exec($sql);

		$this->assertFalse(
			$result,
			'expected the pre-fix bare DROP TABLE (no IF EXISTS) to fail on an absent table'
		);
		$this->assertStringContainsString('no such table', $db->lastErrorMsg());
		$this->assertFalse($this->ipcacheTableExists($db), 'ipcache must NOT have been (re)created -- recovery aborted');
	}
}
