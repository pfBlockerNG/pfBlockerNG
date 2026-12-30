<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4064: a pfSense upgrade defers package install scripts to the next boot, and there runs only those of packages from
 * pfSense's own repository. A package from ours keeps the previous version's service scripts and settings until it is
 * reinstalled. pfSense records a package's version in config.xml when its install step runs, so the package resync, which
 * pfSense runs for every registered package at boot, compares that with the installed version and runs the skipped step.
 */
#[CoversFunction('pfb_install_step_rerun')]
final class InstallStepRerunTest extends TestCase
{
	private array $priorConfig = [];
	private mixed $priorLog = NULL;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorLog = $GLOBALS['pfb']['log'] ?? NULL;
		$GLOBALS['pfb']['log'] = '/dev/null';
		$GLOBALS['pfb_test_install_package_xml_calls'] = [];
		$this->box('1.0', '2.0');
	}

	protected function tearDown(): void
	{
		pfb_feed_pass_release();
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb']['log'] = $this->priorLog;
		unset($GLOBALS['pfb_test_install_package_xml_calls'], $GLOBALS['pfb_test_install_package_xml_throws'], $GLOBALS['pfb_test_install_package_xml_hook'],
			$GLOBALS['pfb_test_package_info'], $GLOBALS['g']['pfblockerng_install'], $GLOBALS['pfb']['hook_lifecycle']);
	}

	/** Another package is registered first; NULL leaves ours unregistered, or without a readable info.xml. */
	private function box(?string $registered, ?string $installed): void
	{
		$packages = [['name' => 'Cron', 'version' => '0.3.8_6', 'configurationfile' => 'cron.xml']];
		if ($registered !== NULL) {
			$packages[] = ['name' => 'pfBlockerNG', 'version' => $registered, 'configurationfile' => 'pfblockerng.xml', 'pfb_settings_version' => $registered,
				'include_file' => '/usr/local/pkg/pfblockerng/pfblockerng.inc'];
		}
		$GLOBALS['config'] = ['installedpackages' => ['package' => $packages]];
		$GLOBALS['pfb_test_package_info'] = $installed === NULL ? []
			: ['pfBlockerNG' => ['name' => 'pfBlockerNG', 'version' => $installed, 'configurationfile' => 'pfblockerng.xml']];
	}

	public function testASkippedInstallStepRunsOnce(): void
	{
		$this->assertTrue(pfb_install_step_rerun());
		$this->assertSame(['pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);

		$this->assertFalse(pfb_install_step_rerun(), 'the resync that the install step runs, and every later one, goes on as usual');
		$this->assertSame(['pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);
	}

	/** @return array<string, array{?string, ?string}> */
	public static function nothingToRun(): array
	{
		return [
			'the install step ran' => ['2.0', '2.0'],
			'pfSense has not registered the package' => [NULL, '2.0'],
			'the installed version cannot be read' => ['2.0', NULL],
			'the installed version is empty' => ['2.0', ''],
		];
	}

	#[DataProvider('nothingToRun')]
	public function testTheResyncGoesOnWhenNoInstallStepWasSkipped(?string $registered, ?string $installed): void
	{
		$this->box($registered, $installed);
		$this->assertFalse(pfb_install_step_rerun());
		$this->assertSame([], $GLOBALS['pfb_test_install_package_xml_calls']);
	}

	/**
	 * The install step throws when it cannot save the settings. Nothing in pfSense's boot-time package start catches that, so it
	 * would keep every package after this one from starting; and pfSense has recorded the new version by then, so the step would
	 * never run again. It has also replaced the package's entry with info.xml's fields: the plugins and the rule hook are gone.
	 */
	public function testAnInstallStepThatThrowsLetsTheResyncGoOnAndIsTriedAgain(): void
	{
		$GLOBALS['pfb_test_install_package_xml_throws'] = new RuntimeException('unable to save source settings family');
		$GLOBALS['g']['pfblockerng_install'] = TRUE;
		$GLOBALS['pfb']['hook_lifecycle'] = 'install';
		$GLOBALS['pfb_test_write_config_args'] = [];
		$entry = config_get_path('installedpackages/package/1');
		$this->assertFalse(pfb_install_step_rerun());
		$this->assertSame($entry, config_get_path('installedpackages/package/1'), 'the whole old entry is back');
		$this->assertSame([[FALSE, TRUE]], array_map(static fn(array $args): array => array_slice($args, 1), $GLOBALS['pfb_test_write_config_args']),
			'the old entry is written back once, without a configuration revision or an HA sync');
		$this->assertArrayNotHasKey('pfblockerng_install', $GLOBALS['g'], 'the resync is not taken for an install');
		$this->assertArrayNotHasKey('hook_lifecycle', $GLOBALS['pfb']);

		unset($GLOBALS['pfb_test_install_package_xml_throws']);
		$this->assertTrue(pfb_install_step_rerun());
		$this->assertSame(['pfBlockerNG', 'pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);
	}

	/** pfSense runs the resync at the end of the install step too. Should the mark not be stored, that resync must not start the step again, without an end. */
	public function testTheResyncOfARunningStepStartsNoOtherWhenTheMarkIsMissing(): void
	{
		$nested = [];
		$GLOBALS['pfb_test_install_package_xml_hook'] = static function () use (&$nested): void {
			if (count($nested) < 3) { // what bounds the test, and nothing on a box
				$nested[] = NULL;
				$nested[array_key_last($nested)] = pfb_install_step_rerun();
			}
		};
		$this->assertTrue(pfb_install_step_rerun());
		$this->assertSame([FALSE], $nested);
		$this->assertSame(['pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);
	}

	/** The step reads config.xml again, so the package list can have changed when it fails: the entry of another package is never overwritten. */
	public function testAFailedStepPutsTheOldEntryWhereThePackageIsNow(): void
	{
		$old = config_get_path('installedpackages/package/1');
		$other = ['name' => 'Backup', 'version' => '1', 'configurationfile' => 'backup.xml'];
		config_set_path('installedpackages/package/2', $other);
		$GLOBALS['pfb_test_install_package_xml_hook'] = static function (): never {
			config_set_path('installedpackages/package', array_slice(config_get_path('installedpackages/package'), 1)); // Cron is removed meanwhile
			throw new RuntimeException('disk full');
		};
		$this->assertFalse(pfb_install_step_rerun());
		$this->assertSame([$old, $other], config_get_path('installedpackages/package'));
	}

	/**
	 * At boot the difference comes from a pfSense upgrade: the install step then restores the settings of its family, as in any upgrade. It runs
	 * though another process holds the feed-pass lock: it waits for that itself.
	 */
	public function testTheStepOfABootLeavesTheSettingsFamilyAlone(): void
	{
		$script = sys_get_temp_dir() . '/pfb_rerun_rc_' . bin2hex(random_bytes(8));
		file_put_contents($script, "sleep 30 & wait\n");
		$GLOBALS['pfb']['boot_script'] = $script;
		$this->box('4.0.0', '4.1.0');
		config_set_path('installedpackages/pfblockerng/config/0/settings_family', '4.0');
		$boot = proc_open(['/bin/sh', $script], [], $pipes);
		$this->assertIsResource($boot);
		try {
			for ($i = 0; $i < 100 && !pfb_resync_at_boot(); $i++) {
				usleep(10000);
			}
			$this->assertTrue(pfb_resync_at_boot(), 'before-state: the box boots');
			$pass = fopen("{$GLOBALS['pfb']['outpostdir']}/pfb_feed_pass.lock", 'c');
			$this->assertTrue(flock($pass, LOCK_EX | LOCK_NB));
			$this->assertTrue(pfb_install_step_rerun());
			$this->assertSame('4.0', config_get_path('installedpackages/pfblockerng/config/0/settings_family'));
		} finally {
			exec('/usr/bin/pkill -KILL -P ' . proc_get_status($boot)['pid']);
			proc_terminate($boot, SIGKILL);
			proc_close($boot);
			unlink($script);
			unset($GLOBALS['pfb']['boot_script']);
		}
	}

	/** pfSense's sync_package() evals this command; the install step has run it already, so nothing after the check may run. */
	public function testTheResyncCommandRunsTheSkippedStepAndStops(): void
	{
		$xml = simplexml_load_file(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertNotFalse($xml);
		$resynced = FALSE;
		eval($xml->custom_php_resync_config_command . "\n\$resynced = TRUE;");
		$this->assertSame(['pfBlockerNG'], $GLOBALS['pfb_test_install_package_xml_calls']);
		$this->assertFalse($resynced, 'the command stops after the install step');
	}
}
