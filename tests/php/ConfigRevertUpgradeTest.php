<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6180: a revert in Config History brings back the settings of an earlier version, and pfSense runs no install step for it. The
 * configuration also has the version that wrote it, so Core's next read of the settings finds the difference and starts the install step,
 * which migrates them as an upgrade does.
 */
#[CoversFunction('pfb_config_revert_check')]
#[CoversFunction('pfb_config_revert_upgrade')]
final class ConfigRevertUpgradeTest extends TestCase
{
	private array $priorConfig = [];
	private array $priorPfb = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_config_revert_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		foreach (['pending_marker' => 'pending', 'dbdir' => 'db', 'outpostdir' => '', 'pkgdbdir' => '', 'core_revision_key' => 'revision.key',
			'log' => 'pfblockerng.log', 'errlog' => 'error.log', 'boot_script' => 'no-boot'] as $key => $name) {
			$GLOBALS['pfb'][$key] = rtrim("{$this->dir}/{$name}", '/');
		}
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_mwexec'] = $GLOBALS['pfb_test_install_package_xml_calls'] = [];
		$this->box('4.0.0', '4.1.0');
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_mwexec'], $GLOBALS['pfb_test_install_package_xml_calls'], $GLOBALS['pfb_test_package_info']);
		rmdir_recursive($this->dir);
	}

	/** A configuration that $registered wrote, NULL for one from before the package, on a box with $installed. */
	private function box(?string $registered, string $installed): void
	{
		$GLOBALS['config'] = ['installedpackages' => ['package' => $registered === NULL ? []
			: [['name' => 'pfBlockerNG', 'version' => $registered, 'configurationfile' => 'pfblockerng.xml']]]];
		$GLOBALS['pfb_test_package_info'] = ['pfBlockerNG' => ['name' => 'pfBlockerNG', 'version' => $installed, 'configurationfile' => 'pfblockerng.xml']];
	}

	/** @return list<string> the upgrades that a read of the settings by Core starts */
	private function started(): array
	{
		$GLOBALS['pfb_test_mwexec'] = [];
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'read'], "{$this->dir}/node_exporter", static fn(): array => []);
		$this->assertArrayHasKey('settings', $reply, (string) json_encode($reply));
		return array_values(array_filter($GLOBALS['pfb_test_mwexec'], static fn(string $command): bool => str_contains($command, 'config_revert')));
	}

	public function testCoresReadOfSettingsOfAnotherVersionStartsOneUpgradeInTheBackground(): void
	{
		$started = $this->started();
		$this->assertCount(1, $started);
		$this->assertMatchesRegularExpression('#^/usr/sbin/daemon -f -p \S+ /usr/local/bin/php -f /usr/local/pkg/pfblockerng/pfblockerng\.inc config_revert$#', $started[0],
			'detached from the read, which has a deadline, and one at a time');
		$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls'], 'the read itself installs nothing');
	}

	/** @return array<string, array{?string, string}> */
	public static function nothingToUpgrade(): array
	{
		return ['settings of the installed version' => ['4.1.0', '4.1.0'], 'a configuration from before the package' => [NULL, '4.1.0']];
	}

	#[DataProvider('nothingToUpgrade')]
	public function testAReadStartsNothingWhenNoRevertToAnotherVersionHappened(?string $registered, string $installed): void
	{
		$this->box($registered, $installed);
		$this->assertSame([], $this->started());
	}

	/** Mid-upgrade, the files are of the new version and the configuration is of the old one: pkg runs the install step itself. */
	public function testAReadStartsNothingWhilePkgRuns(): void
	{
		$this->assertCount(1, $this->started(), 'before-state: no pkg runs');
		$this->assertTrue(copy('/bin/sleep', "{$this->dir}/pkg-static") && chmod("{$this->dir}/pkg-static", 0700));
		$pkg = proc_open(["{$this->dir}/pkg-static", '30'], [], $pipes);
		$this->assertIsResource($pkg);
		try {
			for ($i = 0; $i < 100 && trim((string) @file_get_contents('/proc/' . proc_get_status($pkg)['pid'] . '/comm')) !== 'pkg-static'; $i++) {
				usleep(10000);
			}
			$this->assertSame([], $this->started());
		} finally {
			proc_terminate($pkg, SIGKILL);
			proc_close($pkg);
		}
		$this->assertCount(1, $this->started(), 'the next read after pkg ended starts it');
	}

	/** A pfSense upgrade can leave the same difference (issue #4064): the package resync of that boot runs the install step. */
	public function testAReadStartsNothingWhileTheBoxBoots(): void
	{
		$script = $GLOBALS['pfb']['boot_script'] = "{$this->dir}/rc";
		file_put_contents($script, "sleep 30 & wait\n");
		$boot = proc_open(['/bin/sh', $script], [], $pipes);
		$this->assertIsResource($boot);
		try {
			for ($i = 0; $i < 100 && !pfb_resync_at_boot(); $i++) {
				usleep(10000);
			}
			$this->assertTrue(pfb_resync_at_boot(), 'before-state: the box boots');
			$this->assertSame([], $this->started());
		} finally {
			exec('/usr/bin/pkill -KILL -P ' . proc_get_status($boot)['pid']);
			proc_terminate($boot, SIGKILL);
			proc_close($boot);
		}
	}

	/**
	 * An upgrade from another settings family puts back the settings that the box last had in the new family. After a revert that would undo
	 * the revert.
	 */
	public function testTheUpgradeKeepsTheSettingsThatTheRevertBroughtBack(): void
	{
		$gen = 'installedpackages/pfblockerng/config/0';
		config_set_path($gen, ['enable_cb' => 'on', 'settings_family' => '4.1', 'skipfeed' => '7']);
		$this->assertTrue(pfb_settings_family_save('4.1'));
		config_set_path($gen, ['enable_cb' => 'on', 'settings_family' => '4.0', 'skipfeed' => '3']);

		$this->assertTrue(pfb_config_revert_upgrade());
		$this->assertSame(['pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);
		$this->assertSame('4.1.0', config_get_path('installedpackages/package/0/version'));

		pfb_install_settings_family_capture_restore();	// the install step's own, which the stand-in for pfSense's function does not run
		$this->assertSame('3', config_get_path("{$gen}/skipfeed"));
		$this->assertSame([], $this->started(), 'the next read has nothing left to start');
	}

	public function testTheUpgradeDoesNothingWithoutADifference(): void
	{
		$this->box('4.1.0', '4.1.0');
		$before = $GLOBALS['config'];
		$this->assertFalse(pfb_config_revert_upgrade());
		$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls']);
		$this->assertSame($before, $GLOBALS['config']);
	}
}
