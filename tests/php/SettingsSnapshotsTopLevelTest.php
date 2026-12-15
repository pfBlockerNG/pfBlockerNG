<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4450 (owner, issuecomment-7585929159): the settings snapshots live at the top of /var/db/pfblockerng, root's folder
 * ($pfb['pkgdbdir']), where the released 3.3.9 and 4.0 restore them from. Settings, snapshots, upgrades and downgrades are the
 * driver's. A build after #4530 left its snapshots in the driver's folder; the install moves each one back, never over a newer
 * one at the top.
 */
final class SettingsSnapshotsTopLevelTest extends TestCase
{
	private string $base = '';

	private string $top = '';

	private string $outpost = '';

	/** @var array<string, mixed> */
	private array $saved = [];

	private bool $hadConfig = FALSE;

	private mixed $savedConfig = NULL;

	/** A snapshot as the driver writes it: root's (here the test's user), 0600. */
	private static function slot(string $path, string $content, int $mtime): void
	{
		file_put_contents($path, $content);
		chmod($path, 0600);
		touch($path, $mtime);
	}

	protected function setUp(): void
	{
		$this->base = sys_get_temp_dir() . '/pfbslots' . bin2hex(random_bytes(4));
		$this->top = "{$this->base}/pfblockerng";
		$this->outpost = "{$this->base}/pfb_outpost";
		$this->assertTrue(mkdir($this->top, 0755, TRUE) && mkdir($this->outpost, 0755, TRUE));
		foreach (['pkgdbdir', 'outpostdir'] as $key) {
			$this->saved[$key] = $GLOBALS['pfb'][$key] ?? NULL;
		}
		$GLOBALS['pfb']['pkgdbdir'] = $this->top;
		$GLOBALS['pfb']['outpostdir'] = $this->outpost;
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = ['installedpackages' => ['pfblockerng' => ['config' => ['0' => ['pfb_keep' => 'on']]]]];
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $key => $value) {
			$GLOBALS['pfb'][$key] = $value;
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		rmdir_recursive($this->base);
	}

	public function testASnapshotIsSavedAtTheTopOfRootsFolderAndRestoredFromThere(): void
	{
		$this->assertTrue(pfb_settings_family_save('4.1'));
		$this->assertFileExists("{$this->top}/settings-4.1.xml");
		$this->assertFileDoesNotExist("{$this->outpost}/settings-4.1.xml");

		$GLOBALS['config']['installedpackages']['pfblockerng']['config']['0']['pfb_keep'] = 'off';
		$this->assertTrue(pfb_settings_family_replace('4.1'));
		$this->assertSame('on', $GLOBALS['config']['installedpackages']['pfblockerng']['config']['0']['pfb_keep']);
	}

	public function testASnapshotInTheDriversFolderMovesBackUnlessTheTopHoldsANewerOne(): void
	{
		$me = posix_geteuid();
		self::slot("{$this->outpost}/settings-4.1.xml", 'nightly 4.1', 3000);	// only in the driver's folder
		self::slot("{$this->outpost}/settings-4.0.xml", 'newer 4.0', 2000);	// newer than the top's
		self::slot("{$this->top}/settings-4.0.xml", 'older 4.0', 1000);
		self::slot("{$this->outpost}/settings-3.3.xml", 'adopted 3.3', 1000);	// an adopted copy keeps its source's time
		self::slot("{$this->top}/settings-3.3.xml", '3.3', 1000);

		pfb_settings_slots_return($this->outpost, $this->top, $me);

		$this->assertSame('nightly 4.1', file_get_contents("{$this->top}/settings-4.1.xml"));
		$this->assertSame('newer 4.0', file_get_contents("{$this->top}/settings-4.0.xml"));
		$this->assertSame('3.3', file_get_contents("{$this->top}/settings-3.3.xml"), 'the top keeps a snapshot as new as the copy');
		foreach (['3.3', '4.0', '4.1'] as $family) {
			$this->assertFileDoesNotExist("{$this->outpost}/settings-{$family}.xml", "the driver's folder keeps no snapshot");
		}
	}

	public function testOnlyARegularFileOfTheOwnerMovesBack(): void
	{
		$me = posix_geteuid();
		$elsewhere = "{$this->base}/elsewhere.xml";
		file_put_contents($elsewhere, 'not a snapshot');
		symlink($elsewhere, "{$this->outpost}/settings-4.1.xml");
		self::slot("{$this->outpost}/settings-4.0.xml", 'linked twice', 1000);
		link("{$this->outpost}/settings-4.0.xml", "{$this->base}/second-name.xml");

		self::slot("{$this->outpost}/settings-3.3.xml", 'not 0600', 1000);
		chmod("{$this->outpost}/settings-3.3.xml", 0644);

		pfb_settings_slots_return($this->outpost, $this->top, $me);

		$this->assertFileDoesNotExist("{$this->top}/settings-4.1.xml");
		$this->assertFileDoesNotExist("{$this->top}/settings-4.0.xml");
		$this->assertFileDoesNotExist("{$this->top}/settings-3.3.xml", 'a snapshot no restore accepts stays where it is');
		$this->assertSame('not a snapshot', file_get_contents($elsewhere));
	}

	public function testAFileOfAnotherOwnerStaysWhereItIs(): void
	{
		self::slot("{$this->outpost}/settings-4.1.xml", 'nightly 4.1', 1000);

		pfb_settings_slots_return($this->outpost, $this->top, posix_geteuid() + 1);

		$this->assertFileDoesNotExist("{$this->top}/settings-4.1.xml");
		$this->assertFileExists("{$this->outpost}/settings-4.1.xml");
	}

	/** A newer entry at the top that no restore accepts never costs the good copy in the driver's folder. */
	public function testTheCopyStaysWhenTheTopHoldsNoRestorableSnapshot(): void
	{
		$me = posix_geteuid();
		self::slot("{$this->outpost}/settings-4.1.xml", 'good 4.1', 1000);
		mkdir("{$this->top}/settings-4.1.xml");
		touch("{$this->top}/settings-4.1.xml", 2000);
		self::slot("{$this->outpost}/settings-4.0.xml", 'good 4.0', 1000);
		self::slot("{$this->top}/settings-4.0.xml", 'world-readable 4.0', 2000);
		chmod("{$this->top}/settings-4.0.xml", 0644);

		pfb_settings_slots_return($this->outpost, $this->top, $me);

		$this->assertSame('good 4.1', file_get_contents("{$this->outpost}/settings-4.1.xml"));
		$this->assertSame('good 4.0', file_get_contents("{$this->outpost}/settings-4.0.xml"));
	}

	/** A FIFO is no snapshot: one in the driver's folder stays, and one at the top never costs the good copy. */
	public function testAFifoIsNoSnapshot(): void
	{
		$this->assertTrue(posix_mkfifo("{$this->outpost}/settings-4.1.xml", 0600));
		self::slot("{$this->outpost}/settings-4.0.xml", 'good 4.0', 1000);
		$this->assertTrue(posix_mkfifo("{$this->top}/settings-4.0.xml", 0600));
		touch("{$this->top}/settings-4.0.xml", 2000);

		pfb_settings_slots_return($this->outpost, $this->top, posix_geteuid());

		$this->assertFalse(file_exists("{$this->top}/settings-4.1.xml"), 'a FIFO moved to the top');
		$this->assertSame('good 4.0', file_get_contents("{$this->outpost}/settings-4.0.xml"));
	}

	/** A box whose top folder was never made (Core, which made it, never started) still gets its snapshot back. */
	public function testAMissingTopFolderIsMadeForTheSnapshot(): void
	{
		rmdir($this->top);
		self::slot("{$this->outpost}/settings-4.1.xml", 'nightly 4.1', 3000);

		pfb_settings_slots_return($this->outpost, $this->top, posix_geteuid());

		$this->assertSame('nightly 4.1', @file_get_contents("{$this->top}/settings-4.1.xml"));
		$this->assertFileDoesNotExist("{$this->outpost}/settings-4.1.xml");
	}

	public function testTheInstallMovesThemBack(): void
	{
		$install = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$call = strpos($install, "pfb_settings_slots_return(\$pfb['outpostdir'], \$pfb['pkgdbdir']);");
		$this->assertNotFalse($call);
		$this->assertLessThan((int) strpos($install, 'pfb_install_settings_family_capture_restore();'), $call,
			'the snapshots are at the top before the settings-family restore reads them');
	}
}
