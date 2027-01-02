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
		$GLOBALS['pfb']['pkg_parent'] = getmypid();	// issue #6414: a pkg that another process on this machine runs is not this test's
		$GLOBALS['pfb_test_mwexec'] = $GLOBALS['pfb_test_install_package_xml_calls'] = [];
		$this->box('4.0.0', '4.1.0');
	}

	protected function tearDown(): void
	{
		pfb_feed_pass_release();
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_mwexec'], $GLOBALS['pfb_test_install_package_xml_calls'], $GLOBALS['pfb_test_package_info'],
			$GLOBALS['pfb_test_config_read_hook'], $GLOBALS['pfb_test_install_package_xml_hook']);
		rmdir_recursive($this->dir);
	}

	/** A configuration that $registered wrote, NULL for one from before the package, on a box with $installed. */
	private function box(?string $registered, string $installed): void
	{
		$GLOBALS['config'] = ['installedpackages' => ['package' => $registered === NULL ? []
			: [['name' => 'pfBlockerNG', 'version' => $registered, 'configurationfile' => 'pfblockerng.xml', 'pfb_settings_version' => $registered]]]];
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

	/**
	 * pfSense records the installed version before the install step migrates anything, and the step's first write puts that configuration into
	 * Config History ("Intermediate config write during package install"). It is the entry nearest to the time before the upgrade.
	 */
	public function testSettingsOfTheInstalledVersionThatNoInstallStepFinishedAreUpgraded(): void
	{
		$this->box('4.1.0', '4.1.0');
		config_del_path('installedpackages/package/0/pfb_settings_version');
		$this->assertCount(1, $this->started());
		$this->assertTrue(pfb_config_revert_upgrade());
		$this->assertSame(['pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);
		$this->assertSame([], $this->started(), 'the next read has nothing left to start');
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

	/** @return array<string, array{string}> */
	public static function pkgNames(): array
	{
		return ['pkg' => ['pkg'], 'pkg-static' => ['pkg-static']];
	}

	/**
	 * Mid-upgrade, the files are of the new version and the configuration is of the old one: pkg runs the install step itself. A shell starts
	 * the pkg here, so that it is not this test's own: only the search of every process, as on a firewall, finds it.
	 */
	#[DataProvider('pkgNames')]
	public function testTheUpgradeWaitsForTheNextReadWhilePkgRuns(string $name): void
	{
		$this->assertTrue(copy('/bin/sleep', "{$this->dir}/{$name}") && chmod("{$this->dir}/{$name}", 0700));
		$shell = proc_open(['/bin/sh', '-c', '"$0" 30; :', "{$this->dir}/{$name}"], [2 => ['file', '/dev/null', 'w']], $pipes);	// no "Killed"
		$this->assertIsResource($shell);
		$parent = proc_get_status($shell)['pid'];
		try {
			for ($i = 0; $i < 1000 && exec("/bin/pgrep -P {$parent} -x {$name}") === ''; $i++) {
				usleep(10000);
			}
			$this->assertNotSame('', exec("/bin/pgrep -P {$parent} -x {$name}"), 'before-state: it runs');
			$this->assertCount(1, $this->started(), 'the other tests do not see it (issue #6414)');
			unset($GLOBALS['pfb']['pkg_parent']);
			$this->assertSame([], $this->started(), 'nothing that could take the feed-pass lock from the Update after the upgrade');
			$this->assertFalse(pfb_config_revert_upgrade());
			$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls']);
		} finally {
			$GLOBALS['pfb']['pkg_parent'] = getmypid();
			exec("/usr/bin/pkill -KILL -P {$parent}");
			proc_terminate($shell, SIGKILL);
			proc_close($shell);
		}
		$this->assertTrue(pfb_config_revert_upgrade(), 'the one that a read after the end of pkg starts');
	}

	/** A pfSense upgrade can leave the same difference (issue #4064): the package resync of that boot runs the install step. */
	public function testTheUpgradeWaitsForTheNextReadWhileTheBoxBoots(): void
	{
		$script = $GLOBALS['pfb']['boot_script'] = "{$this->dir}/rc";
		file_put_contents($script, "sleep 30 & wait\n");
		$boot = proc_open(['/bin/sh', $script], [], $pipes);
		$this->assertIsResource($boot);
		try {
			for ($i = 0; $i < 1000 && !pfb_resync_at_boot(); $i++) {
				usleep(10000);
			}
			$this->assertTrue(pfb_resync_at_boot(), 'before-state: the box boots');
			$this->assertFalse(pfb_config_revert_upgrade());
			$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls']);
		} finally {
			exec('/usr/bin/pkill -KILL -P ' . proc_get_status($boot)['pid']);
			proc_terminate($boot, SIGKILL);
			proc_close($boot);
		}
		$this->assertTrue(pfb_config_revert_upgrade(), 'the one that a read after the boot starts');
	}

	/** The upgrade waits for a running feed pass, and the admin can save settings in the meantime: it takes them from config.xml after the wait. */
	public function testTheUpgradeKeepsWhatWasSavedWhileItWaited(): void
	{
		$GLOBALS['pfb_test_config_read_hook'] = function (): void {
			$other = fopen("{$this->dir}/pfb_feed_pass.lock", 'c');
			$this->assertFalse(flock($other, LOCK_EX | LOCK_NB), 'the settings are read once no feed pass can start');
			config_set_path('filter/rule/0/descr', 'saved meanwhile');
		};
		$this->assertTrue(pfb_config_revert_upgrade());
		$this->assertSame('saved meanwhile', config_get_path('filter/rule/0/descr'));
	}

	/** A feed pass can outlast the wait: the step does not run beside it, and the log does not say that it does. */
	public function testTheUpgradeWaitsForTheNextReadWhenAFeedPassOutlastsTheWait(): void
	{
		$pass = fopen("{$this->dir}/pfb_feed_pass.lock", 'c');
		$this->assertTrue(flock($pass, LOCK_EX));
		$this->assertFalse(pfb_config_revert_upgrade(0.1));
		$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls']);
		$this->assertStringNotContainsString('WITHOUT', @file_get_contents($GLOBALS['pfb']['log']) . @file_get_contents($GLOBALS['pfb']['errlog']));

		fclose($pass);
		$this->assertTrue(pfb_config_revert_upgrade(0.1));
	}

	/** A WAN address change resyncs the packages too. An install step holds the feed-pass lock and has not marked the settings yet: no second one. */
	public function testAPackageResyncStartsNoSecondInstallStepBesideARunningOne(): void
	{
		$running = fopen("{$this->dir}/pfb_feed_pass.lock", 'c');
		$this->assertTrue(flock($running, LOCK_EX));
		$this->assertFalse(pfb_install_step_rerun());
		$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls']);

		fclose($running);
		$GLOBALS['pfb_test_install_package_xml_hook'] = static fn() => throw new RuntimeException('a migration failed');
		$this->assertFalse(pfb_install_step_rerun());
		$this->assertCount(1, $GLOBALS['pfb_test_install_package_xml_calls']);
		$after = fopen("{$this->dir}/pfb_feed_pass.lock", 'c');
		$this->assertTrue(flock($after, LOCK_EX | LOCK_NB), 'the resync goes on after a failed step: its Update needs the lock');
	}

	/** The resync read config.xml before the running install step marked the settings there: it must not write that copy back. */
	public function testAPackageResyncStartsNoSecondInstallStepAfterOneThatHasJustEnded(): void
	{
		$GLOBALS['pfb_test_config_read_hook'] = static fn() => config_set_path('installedpackages/package/0/pfb_settings_version', '4.1.0');
		$this->assertFalse(pfb_install_step_rerun());
		$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls']);
		$after = fopen("{$this->dir}/pfb_feed_pass.lock", 'c');
		$this->assertTrue(flock($after, LOCK_EX | LOCK_NB), 'the resync goes on: its Update needs the lock');
	}

	/** @return array<string, array{callable(): bool}> */
	public static function upgrades(): array
	{
		return ["started by Core's read" => [pfb_config_revert_upgrade(...)], 'by a package resync before that read' => [pfb_install_step_rerun(...)]];
	}

	/**
	 * An upgrade from another settings family puts back the settings that the box last had in the new family. After a revert that would undo
	 * the revert.
	 */
	#[DataProvider('upgrades')]
	public function testTheUpgradeKeepsTheSettingsThatTheRevertBroughtBack(callable $upgrade): void
	{
		$gen = 'installedpackages/pfblockerng/config/0';
		config_set_path($gen, ['enable_cb' => 'on', 'settings_family' => '4.1', 'skipfeed' => '7']);
		$this->assertTrue(pfb_settings_family_save('4.1'));
		config_set_path($gen, ['enable_cb' => 'on', 'settings_family' => '4.0', 'skipfeed' => '3']);

		$this->assertTrue($upgrade());
		$this->assertSame(['pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);
		$this->assertSame('4.1.0', config_get_path('installedpackages/package/0/version'));

		pfb_install_settings_family_capture_restore();	// the install step's own, which the stand-in for pfSense's function does not run
		$this->assertSame('3', config_get_path("{$gen}/skipfeed"));
		$this->assertSame([], $this->started(), 'the next read has nothing left to start');
	}

	/** Core's next read tries again, each quarter hour: that must not push the admin's revisions out of Config History. */
	public function testAFailingUpgradeAddsNoRevisionWhenItIsTriedAgain(): void
	{
		$GLOBALS['pfb_test_install_package_xml_hook'] = static function (): void {
			pfb_install_settings_family_capture_restore();	// the install step's own first writes
			throw new RuntimeException('a later migration failed');
		};
		config_set_path('installedpackages/pfblockerng/config/0', ['enable_cb' => 'on', 'settings_family' => '4.0']);
		$this->assertFalse(pfb_config_revert_upgrade());
		$GLOBALS['pfb_test_write_config_args'] = [];
		$this->assertFalse(pfb_config_revert_upgrade());
		$this->assertCount(2, $GLOBALS['pfb_test_install_package_xml_calls'], 'it is tried again');
		$this->assertSame([], array_filter($GLOBALS['pfb_test_write_config_args'], static fn(array $args): bool => $args[1]));
	}

	/** At its very end, so that an install step that stops earlier runs again; written at once, as the package resync reads config.xml afresh. */
	public function testTheInstallStepMarksTheSettingsAtItsEnd(): void
	{
		config_del_path('installedpackages/package/0/pfb_settings_version');
		$GLOBALS['pfb_test_write_config_args'] = [];
		pfb_install_step_mark();
		$this->assertSame('4.1.0', config_get_path('installedpackages/package/0/pfb_settings_version'));
		$this->assertSame([[FALSE, TRUE]], array_map(static fn(array $args): array => array_slice($args, 1), $GLOBALS['pfb_test_write_config_args']));

		$install = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$this->assertMatchesRegularExpression(
			"/pfb_repo_conf_regenerate\\(\\);.*if \\(!\\\$pfb\\['dnsbl_upgrade_prepare_failed'\\]\\) \\{ pfb_install_step_mark\\(\\); \\}\\s*unset\\(\\\$g\\[/s",
			$install
		);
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
