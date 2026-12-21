<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * Issue #5330 -- pfSense writes config.xml as last writer wins, with the whole file, and its own pages take no lock, so
 * pfBlockerNG's writers take none either: they read, change and call write_config(). A save made while another process
 * holds the lock pfBlockerNG used to take ('pfb_dns_config') is written all the same, and nothing is refused for it.
 */
final class ConfigWritesTakeNoLockTest extends TestCase
{
	private const SETS = 'installedpackages/pfblockerngcredentials/config';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_config_writes_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['log' => "{$this->dir}/p.log", 'errlog' => "{$this->dir}/e.log", 'runlog' => '',
			'pending_marker' => "{$this->dir}/pending", 'core_settings_failed' => "{$this->dir}/failed",
			'core_socket' => "{$this->dir}/none.sock"] + $this->priorPfb;
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;	// another process holds 'pfb_dns_config' for good
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_try_lock_fail']);
		rmdir_recursive($this->dir);
	}

	public function testACredentialSetIsSavedWhileAnotherProcessHoldsTheOldLock(): void
	{
		$this->assertSame([], config_get_path(self::SETS, []), 'before-state: no set is stored');

		$errors = pfb_credential_set_save(['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => 'v']);

		$this->assertSame([], $errors, 'nothing is refused');
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'config.xml is written once');
		$this->assertSame(['mine'], array_column(config_get_path(self::SETS, []), 'id'), 'the set is stored');
		$this->assertFileExists("{$this->dir}/pending", 'the change is marked for an Update');
	}

	public function testTheDnsblCategoryPageSavesWhileAnotherProcessHoldsTheOldLock(): void
	{
		$result = "{$this->dir}/result.json";
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/GroupsPageWorker.php', 'blacklist', 'lock_taken', $result, '{}'], 60.0);
		$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}{$process['stdout']}");
		$page = json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);

		$this->assertSame('Never', $page['before']['installedpackages']['pfblockerngblacklist']['blacklist_freq'], 'before-state: the stored schedule is Never');
		$this->assertSame([], $page['inputErrors'], 'nothing is refused');
		$this->assertSame(['[ pfBlockerNG ] save DNSBL Category settings'], $page['writes'], 'config.xml is written once');
		$this->assertSame('EveryDay', $page['disk']['installedpackages']['pfblockerngblacklist']['blacklist_freq'], 'the posted schedule is saved');
		$this->assertTrue($page['pendingMarked'], 'the Update is pending');
	}
}
