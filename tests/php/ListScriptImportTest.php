<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: Core keeps the list scripts. On install or resync the driver sends 4.0's admin scripts (its list_scripts/ folder
 * and the package folder) to Core once: each one Core saved is removed from the driver's folder, so a feed's saved bare name
 * now finds it in Core.
 */
#[CoversFunction('pfb_list_scripts_import')]
final class ListScriptImportTest extends TestCase
{
	private string $dir = '';
	private FakeListScriptCore $core;
	private int $sleeps = 0;

	protected function setUp(): void
	{
		require_once __DIR__ . '/FakeListScriptCore.php';
		$this->dir = sys_get_temp_dir() . '/pfb_list_import_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir("{$this->dir}/list_scripts", 0755, TRUE));
		$this->core = new FakeListScriptCore();
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	private function import(): void
	{
		pfb_list_scripts_import($this->core, function (): void {
			$this->sleeps++;
		}, ["{$this->dir}/list_scripts", $this->dir]);
	}

	/**
	 * Scenario: an upgrade from 4.0 with admin scripts in both folders.
	 * Given an IP pre-script in list_scripts/, a DNSBL post-script at the package folder and a file that is no list script,
	 * When the resync imports them,
	 * Then Core holds both scripts by their bare names with their content, and only those two files are gone.
	 */
	public function testFourPointZeroScriptsMoveIntoCoreOnce(): void
	{
		file_put_contents("{$this->dir}/list_scripts/ip_pre_mine.sh", "#!/bin/sh\nexit 0\n");
		file_put_contents("{$this->dir}/dnsbl_post_old.py", "#!/path/to/python3\n");
		file_put_contents("{$this->dir}/pfblockerng.inc", "<?php\n");

		$this->import();

		$this->assertSame(['ip_pre_mine.sh' => ["#!/bin/sh\nexit 0\n", FALSE], 'dnsbl_post_old.py' => ["#!/path/to/python3\n", FALSE]],
			$this->core->scripts);
		$this->assertFileDoesNotExist("{$this->dir}/list_scripts/ip_pre_mine.sh");
		$this->assertFileDoesNotExist("{$this->dir}/dnsbl_post_old.py");
		$this->assertFileExists("{$this->dir}/pfblockerng.inc");

		// A second resync has nothing left to send, and does not even ask Core.
		$this->core->calls = [];
		$this->import();
		$this->assertSame([], $this->core->calls);
	}

	/** A script list_scripts/ holds wins over a same-named one the package folder still holds, as Core's lookup did. */
	public function testTheListScriptsFolderWinsOverThePackageFolder(): void
	{
		file_put_contents("{$this->dir}/list_scripts/ip_pre_twin.sh", "first\n");
		file_put_contents("{$this->dir}/ip_pre_twin.sh", "second\n");
		$this->import();
		$this->assertSame(['ip_pre_twin.sh' => ["first\n", FALSE]], $this->core->scripts);
	}

	/** WHEN Core does not answer, even after the resync's wait, THEN every script stays where it is, for the next resync. */
	public function testScriptsStayWhenCoreDoesNotAnswer(): void
	{
		file_put_contents("{$this->dir}/ip_pre_mine.sh", "x\n");
		$this->core->down = TRUE;
		$this->import();
		$this->assertFileExists("{$this->dir}/ip_pre_mine.sh");
		$this->assertGreaterThan(0, $this->sleeps, 'the import waits for a Core that is still starting');
		$this->assertNotContains('SaveListScript', $this->core->methods());
	}

	/** A script Core refuses (a reserved name, issue #5137, whether a built-in has it or not) or one that is not UTF-8 stays where it is. */
	public function testAScriptCoreCannotTakeStays(): void
	{
		$this->core->scripts['ip_pre_pfB_AWS_EU.star'] = ["shipped\n", TRUE];
		file_put_contents("{$this->dir}/list_scripts/ip_pre_pfB_AWS_EU.star", "mine\n");
		file_put_contents("{$this->dir}/list_scripts/ip_pre_pfb_mine.sh", "mine\n");
		file_put_contents("{$this->dir}/list_scripts/ip_pre_latin1.sh", "caf\xe9\n");
		$this->import();
		$this->assertFileExists("{$this->dir}/list_scripts/ip_pre_pfB_AWS_EU.star");
		$this->assertFileExists("{$this->dir}/list_scripts/ip_pre_pfb_mine.sh");
		$this->assertFileExists("{$this->dir}/list_scripts/ip_pre_latin1.sh");
		$this->assertSame(['ip_pre_pfB_AWS_EU.star' => ["shipped\n", TRUE]], $this->core->scripts);
	}

	// The package resync imports before it rewrites the lists and before either branch, so the Update it starts finds them.
	public function testThePackageResyncImportsFirst(): void
	{
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertSame(1, preg_match('~<custom_php_resync_config_command>(.*?)</custom_php_resync_config_command>~s', $xml, $m));
		$import = strpos($m[1], 'pfb_list_scripts_import(');
		$this->assertNotFalse($import, 'the resync imports the scripts');
		$this->assertLessThan((int) strpos($m[1], 'pfb_list_scripts_star_retire('), $import, 'before the lists are rewritten');
		$this->assertLessThan((int) strpos($m[1], 'pfb_resync_at_boot()'), $import, 'before the boot and the Update branch');
	}
}
