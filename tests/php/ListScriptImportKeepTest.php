<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: Core keeping an admin script of a 4.0 script's name does not prove that the 4.0 one moved: the admin may have
 * created it before a late import. The import removes the 4.0 file only when Core's copy has its content.
 */
#[CoversFunction('pfb_list_scripts_import')]
final class ListScriptImportKeepTest extends TestCase
{
	private const NAME = 'ip_pre_mine.sh';

	private string $dir = '';
	private array $saved = [];
	private FakeListScriptCore $core;

	protected function setUp(): void
	{
		global $pfb;
		require_once __DIR__ . '/FakeListScriptCore.php';
		$this->saved = is_array($pfb) ? $pfb : [];
		$this->dir = sys_get_temp_dir() . '/pfb_list_keep_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir("{$this->dir}/list_scripts", 0755, TRUE));
		$pfb['log'] = "{$this->dir}/pfblockerng.log";
		$pfb['errlog'] = "{$this->dir}/error.log";
		file_put_contents("{$this->dir}/list_scripts/" . self::NAME, "from 4.0\n");
		file_put_contents("{$this->dir}/" . self::NAME, "shadowed\n");
		$this->core = new FakeListScriptCore();
	}

	protected function tearDown(): void
	{
		global $pfb;
		$pfb = $this->saved;
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	private function import(?callable $sleep, ?callable $call = NULL): void
	{
		pfb_list_scripts_import($call ?? $this->core, $sleep, ["{$this->dir}/list_scripts", $this->dir]);
	}

	private function assertBothFilesStay(): void
	{
		$this->assertSame("from 4.0\n", @file_get_contents("{$this->dir}/list_scripts/" . self::NAME));
		$this->assertSame("shadowed\n", @file_get_contents("{$this->dir}/" . self::NAME));
	}

	/**
	 * Scenario: the admin created the script in Core before the import ran.
	 * Given Core keeps another body under the 4.0 script's name,
	 * When the maintenance and then a resync import,
	 * Then both 4.0 files and Core's body stay; only the resync logs it, naming the file that 4.0 ran.
	 */
	public function testAFileWithOtherContentThanCoresCopyStays(): void
	{
		$this->core->scripts[self::NAME] = ["the admin's\n", FALSE];
		$this->import(NULL);
		$this->assertBothFilesStay();
		$this->assertFileDoesNotExist("{$this->dir}/error.log", 'the quarter-hour run writes no error line');
		$this->assertFileDoesNotExist("{$this->dir}/pfblockerng.log");

		$this->import(static function (): void {
		});
		$this->assertBothFilesStay();
		$this->assertSame([self::NAME => ["the admin's\n", FALSE]], $this->core->scripts);
		$log = (string) @file_get_contents("{$this->dir}/error.log");
		$this->assertStringContainsString('different content', $log);
		$this->assertStringContainsString("{$this->dir}/list_scripts/" . self::NAME, $log);
	}

	/** WHEN Core's copy has the content of the file 4.0 ran THEN that file goes, with the copy it shadowed. */
	public function testAFileWithTheContentOfCoresCopyIsRemoved(): void
	{
		$this->core->scripts[self::NAME] = ["from 4.0\n", FALSE];
		$this->import(NULL);
		$this->assertFileDoesNotExist("{$this->dir}/list_scripts/" . self::NAME);
		$this->assertFileDoesNotExist("{$this->dir}/" . self::NAME);
		$this->assertSame([self::NAME => ["from 4.0\n", FALSE]], $this->core->scripts);
	}

	/** WHEN Core lists the name but cannot read it THEN the files stay. */
	public function testAFailedReadCountsAsDifferent(): void
	{
		$this->core->scripts[self::NAME] = ["from 4.0\n", FALSE];
		$this->import(NULL, fn (string $method, array $params = [], ...$rest): array => $method === 'ReadListScript'
			? ['status' => 0, 'body' => NULL, 'error' => 'timed out'] : ($this->core)($method, $params, ...$rest));
		$this->assertBothFilesStay();
	}
}
