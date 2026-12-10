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

	protected function setUp(): void
	{
		$this->base = sys_get_temp_dir() . '/pfbslots' . bin2hex(random_bytes(4));
		$this->top = "{$this->base}/pfblockerng";
		$this->outpost = "{$this->base}/pfb_outpost";
		$this->assertTrue(mkdir($this->top, 0755, TRUE) && mkdir($this->outpost, 0755, TRUE));
		foreach (['pkgdbdir', 'outpostdir', 'downgrade_context_path'] as $key) {
			$this->saved[$key] = $GLOBALS['pfb'][$key] ?? NULL;
		}
		$GLOBALS['pfb']['pkgdbdir'] = $this->top;
		$GLOBALS['pfb']['outpostdir'] = $this->outpost;
		$GLOBALS['pfb']['downgrade_context_path'] = "{$this->base}/context.json";
		$GLOBALS['config'] = ['installedpackages' => ['pfblockerng' => ['config' => ['0' => ['pfb_keep' => 'on']]]]];
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $key => $value) {
			$GLOBALS['pfb'][$key] = $value;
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
		file_put_contents("{$this->outpost}/settings-4.1.xml", 'nightly 4.1');	// only in the driver's folder
		file_put_contents("{$this->outpost}/settings-4.0.xml", 'newer 4.0');	// newer than the top's
		touch("{$this->outpost}/settings-4.0.xml", 2000);
		file_put_contents("{$this->top}/settings-4.0.xml", 'older 4.0');
		touch("{$this->top}/settings-4.0.xml", 1000);
		file_put_contents("{$this->outpost}/settings-3.3.xml", 'older 3.3');	// older than the top's, as an adopted copy
		touch("{$this->outpost}/settings-3.3.xml", 1000);
		file_put_contents("{$this->top}/settings-3.3.xml", 'newer 3.3');
		touch("{$this->top}/settings-3.3.xml", 2000);

		pfb_settings_slots_return($this->outpost, $this->top, $me);

		$this->assertSame('nightly 4.1', file_get_contents("{$this->top}/settings-4.1.xml"));
		$this->assertSame('newer 4.0', file_get_contents("{$this->top}/settings-4.0.xml"));
		$this->assertSame('newer 3.3', file_get_contents("{$this->top}/settings-3.3.xml"), 'a newer snapshot at the top is kept');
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
		file_put_contents("{$this->outpost}/settings-4.0.xml", 'linked twice');
		link("{$this->outpost}/settings-4.0.xml", "{$this->base}/second-name.xml");

		pfb_settings_slots_return($this->outpost, $this->top, $me);

		$this->assertFileDoesNotExist("{$this->top}/settings-4.1.xml");
		$this->assertFileDoesNotExist("{$this->top}/settings-4.0.xml");
		$this->assertSame('not a snapshot', file_get_contents($elsewhere));
	}

	public function testTheInstallMovesThemBack(): void
	{
		$install = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$this->assertStringContainsString("pfb_settings_slots_return(\$pfb['outpostdir'], \$pfb['pkgdbdir']);", $install);
	}
}
