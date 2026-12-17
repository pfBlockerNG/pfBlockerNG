<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: the import of 4.0's list scripts never replaces what Core already keeps. A copy 4.0 shadowed (one in the package
 * folder beside a same-named one in list_scripts/) goes with the copy that moved, so a later resync cannot send it over a
 * script the admin has since edited in Core.
 */
#[CoversFunction('pfb_list_scripts_import')]
final class ListScriptImportOnceTest extends TestCase
{
	private string $dir = '';
	private FakeListScriptCore $core;

	protected function setUp(): void
	{
		require_once __DIR__ . '/FakeListScriptCore.php';
		$this->dir = sys_get_temp_dir() . '/pfb_list_once_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir("{$this->dir}/list_scripts", 0755, TRUE));
		$this->core = new FakeListScriptCore();
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	private function import(): void
	{
		pfb_list_scripts_import($this->core, static function (): void {
		}, ["{$this->dir}/list_scripts", $this->dir]);
	}

	/**
	 * Scenario: a 4.0 box kept two copies of one script, and the admin edits the moved one in Core.
	 * Given ip_pre_twin.sh in list_scripts/ (the one 4.0 ran) and a stale one in the package folder,
	 * When a resync imports, the admin edits the script in Core, and a later resync imports again,
	 * Then the first import leaves neither copy behind, and the later one keeps the admin's edit and the differing file.
	 */
	public function testAShadowedCopyNeverReplacesTheScriptCoreKeeps(): void
	{
		file_put_contents("{$this->dir}/list_scripts/ip_pre_twin.sh", "current\n");
		file_put_contents("{$this->dir}/ip_pre_twin.sh", "stale\n");
		$this->import();
		$this->assertSame(['ip_pre_twin.sh' => ["current\n", FALSE]], $this->core->scripts);
		$this->assertFileDoesNotExist("{$this->dir}/ip_pre_twin.sh", 'the shadowed copy goes with the one that moved');

		$this->core->scripts['ip_pre_twin.sh'] = ["edited\n", FALSE];
		file_put_contents("{$this->dir}/ip_pre_twin.sh", "stale again\n");
		$this->import();
		$this->assertSame(['ip_pre_twin.sh' => ["edited\n", FALSE]], $this->core->scripts, 'Core already keeps it: never replaced');
		$this->assertFileExists("{$this->dir}/ip_pre_twin.sh", "its content is not Core's copy's");
	}
}
