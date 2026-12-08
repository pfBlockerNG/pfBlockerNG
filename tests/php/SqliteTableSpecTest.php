<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_sqlite_table_spec() — maps a numeric SQLite3 handle index (5 or 7) to its
 * table name + CREATE statement, extracted out of pfb_open_sqlite()'s
 * if/elseif chain so the mapping is unit-testable in isolation. The table name is
 * what DB-corruption recovery drops and re-creates, so it must be the table the
 * CREATE statement builds.
 */
#[CoversFunction('pfb_sqlite_table_spec')]
final class SqliteTableSpecTest extends TestCase
{
	public static function tableIndexProvider(): array
	{
		return [
			'5 asncache'     => [5, 'asncache'],
			'7 ipcache'      => [7, 'ipcache'],
		];
	}

	public function testTableFourIsAReservedEmptySlot(): void
	{
		$spec = pfb_sqlite_table_spec(4);

		$this->assertSame('', $spec['db_table']);
		$this->assertSame('', $spec['db_create']);
	}

	#[DataProvider('tableIndexProvider')]
	public function testKnownIndexMapsToExpectedTableName(int $table, string $expectedDbTable): void
	{
		$spec = pfb_sqlite_table_spec($table);

		$this->assertSame($expectedDbTable, $spec['db_table']);
		$this->assertStringContainsString("CREATE TABLE IF NOT EXISTS {$expectedDbTable}", $spec['db_create']);
	}

	public function testUnknownIndexReturnsEmptyBehaviourPreservingDefault(): void
	{
		// An index no database answers to opens nothing.
		$spec = pfb_sqlite_table_spec(99);

		$this->assertSame('', $spec['db_table']);
		$this->assertSame('', $spec['db_create']);
		$this->assertNull(pfb_open_sqlite(99, 'unknown table'));
	}
}
