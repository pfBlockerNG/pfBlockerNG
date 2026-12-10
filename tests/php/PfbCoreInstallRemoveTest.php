<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4450 (owner, issuecomment-7585929159): a keep-off package removal removes Core's install once Core has stopped: its
 * database folder (the subfolder core/ of root's /var/db/pfblockerng), its log and state folders and its share (issue #3842:
 * the state folder holds Core's data and lock). Root never follows a link there: Core's user (#4229) can point any of them, or
 * anything in them, at a file of root's. Root's folders above Core's go with them, once empty. A keep-on removal leaves all of
 * it for the reinstall, and a Core that outlived the stop keeps its install too, since it could write there again.
 */
#[CoversFunction('pfb_core_install_remove')]
final class PfbCoreInstallRemoveTest extends TestCase
{
	private array $savedPfb;
	private string $dir;
	/** @var array<string, string> each folder of Core's install */
	private array $core;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_install_' . bin2hex(random_bytes(8));
		$this->core = ['dbdir' => "{$this->dir}/db/core", 'corelogdir' => "{$this->dir}/log/core", 'core_state' => "{$this->dir}/state",
			'coreshare' => "{$this->dir}/share"];
		foreach ($this->core as $key => $path) {
			$this->assertTrue(mkdir("{$path}/sub", 0700, TRUE));
			file_put_contents("{$path}/sub/file", 'x');
			$GLOBALS['pfb'][$key] = $path;
		}
		$GLOBALS['pfb']['pkgdbdir'] = "{$this->dir}/db";
		$GLOBALS['pfb']['logdir'] = "{$this->dir}/log";
		$GLOBALS['pfb']['core_pidfile'] = "{$this->dir}/pfb_core.pid";
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_update_status'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		unset($GLOBALS['pfb_test_valid_pids'], $GLOBALS['pfb_test_update_status']);
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	public function testAKeepOffRemovalDeletesCoresInstallAndRootsEmptyFoldersAboveIt(): void
	{
		pfb_core_install_remove(PfbToggle::Off);

		foreach ($this->core as $path) {
			$this->assertFileDoesNotExist($path);
		}
		$this->assertFileDoesNotExist("{$this->dir}/db", "root's database folder, empty once Core's is gone");
		$this->assertFileDoesNotExist("{$this->dir}/log", "root's log folder, empty once Core's is gone");
	}

	public function testAKeepOnRemovalKeepsCoresInstall(): void
	{
		pfb_core_install_remove(PfbToggle::On);

		foreach ($this->core as $path) {
			$this->assertFileExists("{$path}/sub/file", 'keep on must leave Core\'s install for the reinstall');
		}
	}

	public function testACoreThatOutlivedTheStopKeepsItsInstall(): void
	{
		$GLOBALS['pfb_test_valid_pids'][$GLOBALS['pfb']['core_pidfile']] = TRUE;

		pfb_core_install_remove(PfbToggle::Off);

		foreach ($this->core as $path) {
			$this->assertFileExists("{$path}/sub/file");
		}
		$this->assertStringContainsString('Core is still running', implode("\n", $GLOBALS['pfb_test_update_status']));
	}

	/**
	 * Each folder, and an entry inside one, is a link to a sentinel of root's, a file and a folder: the link goes, and what it
	 * points at stays.
	 */
	public function testRootNeverFollowsALinkInCoresInstall(): void
	{
		$root = "{$this->dir}/root-only";
		$this->assertTrue(mkdir("{$root}/dir", 0700, TRUE));
		file_put_contents("{$root}/file", 'root');
		file_put_contents("{$root}/dir/file", 'root');
		foreach ($this->core as $path) {
			exec('rm -rf ' . escapeshellarg($path));
		}
		$this->assertTrue(symlink("{$root}/dir", $this->core['dbdir']));
		$this->assertTrue(symlink("{$root}/file", $this->core['core_state']));
		foreach (['corelogdir', 'coreshare'] as $key) {
			$this->assertTrue(mkdir($this->core[$key]));
			$this->assertTrue(symlink("{$root}/dir", "{$this->core[$key]}/linked"));
			$this->assertTrue(symlink("{$root}/file", "{$this->core[$key]}/linked-file"));
		}

		pfb_core_install_remove(PfbToggle::Off);

		$this->assertSame('root', file_get_contents("{$root}/file"));
		$this->assertSame('root', file_get_contents("{$root}/dir/file"));
		foreach ($this->core as $path) {
			$this->assertFalse(is_link($path) || file_exists($path), "{$path} is left");
		}
	}

	/**
	 * The removal stops Core before it removes Core's install; before that it removes only root's own entries: the driver's
	 * folder, and the top of the database and log folders apart from Core's subfolders.
	 */
	public function testTheRemovalRemovesCoresInstallOnlyAfterStoppingCore(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($source, 'function pfblockerng_php_pre_deinstall_command');
		$this->assertNotFalse($start);
		$body = substr($source, $start, strpos($source, "\n}\n", $start) - $start);
		$stop = strpos($body, "stop_service('pfb_core');");
		$remove = strpos($body, "pfb_core_install_remove(\$pfb['keep']);");
		$this->assertNotFalse($stop, 'the removal stops pfb_core');
		$this->assertNotFalse($remove, 'the removal calls pfb_core_install_remove with Keep Settings');
		$this->assertGreaterThan($stop, $remove, 'a running Core could write its folders again after the delete');
		foreach (['dbdir', 'pkgdbdir', 'logdir'] as $key) {
			$this->assertDoesNotMatchRegularExpression("~rmdir_recursive\\(\"?\\{?\\\$pfb\\['{$key}'\\]\\}?\"?\\)~", $body,
				"removing {$key} whole removes Core's folder in it while Core runs");
		}
	}

	/** Root's entries at the top of the database and log folders go, Core's subfolders stay for the step after the stop. */
	public function testRootsEntriesGoAndCoresSubfolderStays(): void
	{
		file_put_contents("{$this->dir}/db/settings-4.1.xml", 'snapshot');
		$this->assertTrue(mkdir("{$this->dir}/db/mine"));
		file_put_contents("{$this->dir}/log/pfblockerng.log", 'log');

		pfb_remove_all_but($GLOBALS['pfb']['pkgdbdir'], $GLOBALS['pfb']['dbdir']);
		pfb_remove_all_but($GLOBALS['pfb']['logdir'], $GLOBALS['pfb']['corelogdir']);

		$this->assertSame(['core'], array_values(array_diff(scandir("{$this->dir}/db"), ['.', '..'])));
		$this->assertSame(['core'], array_values(array_diff(scandir("{$this->dir}/log"), ['.', '..'])));
		$this->assertFileExists("{$this->core['dbdir']}/sub/file");
	}
}
