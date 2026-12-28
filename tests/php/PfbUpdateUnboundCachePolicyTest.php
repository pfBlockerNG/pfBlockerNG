<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_update_unbound() owns the opt-in bulk DNSBL cache policy. A successful data
 * swap retains the cache by default; when enabled, the full flush happens only after
 * the applied-generation handshake. Restart fallback never issues a post-swap flush.
 */
#[CoversFunction('pfb_update_unbound')]
final class PfbUpdateUnboundCachePolicyTest extends TestCase
{
	private string $dir;
	private array $savedPfb = [];
	private array $savedG = [];
	private array $savedConfig = [];
	private bool $hadConfig = FALSE;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_update_unbound_cache_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		foreach ([
			'dnsbldir', 'dbdir', 'dnsbl_file', 'dnsdir', 'dnsbl_cache', 'unbound_py_count',
			'unbound_py_sources', 'unbound_py_rawdir', 'unbound_py_data', 'unbound_py_zone',
			'unbound_py_reject_stats', 'chroot_cmd', 'dnsbl_python_unmount',
			'dnsbl_cache_flush',
			'enable', 'dnsbl', 'save', 'dnsbl_tld_wildcard', 'domain_update', 'reuse_dnsbl',
			'dnsbl_unlock', 'keep', 'install', 'errlog', 'log', 'php',
		] as $key) {
			$this->savedPfb[$key] = array_key_exists($key, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$key] : FALSE;
		}
		$this->savedG['varrun_path'] = array_key_exists('varrun_path', $GLOBALS['g'] ?? [])
			? $GLOBALS['g']['varrun_path'] : FALSE;
		$this->hadConfig = array_key_exists('unbound', $GLOBALS['config'] ?? []);
		$this->savedConfig = $GLOBALS['config']['unbound'] ?? [];

		$dnsdir = "{$this->dir}/dnsdir";
		mkdir($dnsdir);
		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'], [
			'dnsbldir' => $this->dir,
			'dbdir' => $this->dir,
			'dnsbl_file' => "{$this->dir}/pfb_dnsbl",
			'dnsdir' => $dnsdir,
			'dnsbl_cache' => "{$this->dir}/pfb_py_cache.sqlite",
			'unbound_py_count' => "{$this->dir}/pfb_py_count",
			'unbound_py_sources' => "{$this->dir}/pfb_py_sources.json",
			'unbound_py_rawdir' => "{$this->dir}/pfb_py_raw",
			'unbound_py_data' => "{$this->dir}/pfb_py_data",
			'unbound_py_zone' => "{$this->dir}/pfb_py_zone",
			'unbound_py_reject_stats' => "{$this->dir}/pfb_py_reject_stats.json",
			'chroot_cmd' => "{$this->dir}/unbound-control-recorder",
			'dnsbl_python_unmount' => FALSE,

			'dnsbl_cache_flush' => PfbToggle::Off,
			'enable' => PfbToggle::On,
			'dnsbl' => PfbToggle::On,
			'save' => TRUE,
			'dnsbl_tld_wildcard' => FALSE,
			'domain_update' => FALSE,
			'reuse_dnsbl' => '',
			'dnsbl_unlock' => "{$this->dir}/dnsbl_unlock",
			'keep' => PfbToggle::On,
			'install' => FALSE,
			'errlog' => "{$this->dir}/error.log",
			'log' => "{$this->dir}/pfblockerng.log",
		]);
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['config']['unbound'] = ['python' => 'on', 'python_script' => 'pfb_unbound'];
		$GLOBALS['pfb_test_process_running'] = ['unbound' => TRUE];
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "1\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{"feeds":[]}');
		file_put_contents($GLOBALS['pfb']['unbound_py_reject_stats'], '[]');
		file_put_contents("{$this->dir}/unbound.conf", "python-script: pfb_unbound.py\n");
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "1\n");
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $key => $value) {
			if ($value === FALSE) {
				unset($GLOBALS['pfb'][$key]);
			} else {
				$GLOBALS['pfb'][$key] = $value;
			}
		}
		foreach ($this->savedG as $key => $value) {
			if ($value === FALSE) {
				unset($GLOBALS['g'][$key]);
			} else {
				$GLOBALS['g'][$key] = $value;
			}
		}
		if ($this->hadConfig) {
			$GLOBALS['config']['unbound'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']['unbound']);
		}
		unset(
			$GLOBALS['pfb_test_process_running'],
			$GLOBALS['pfb_test_sysctl'],
			$GLOBALS['pfb_test_unbound_py_sentinel_published']
		);
		rmdir_recursive($this->dir);
	}

	private function installRecorder(string $log): void
	{
		$marker = escapeshellarg("{$this->dir}/pfb_py_reload.applied");
		$runtime_log = escapeshellarg($GLOBALS['pfb']['log']);
		file_put_contents(
			$GLOBALS['pfb']['chroot_cmd'],
			"#!/bin/sh\n"
			. "if grep -q 'zero-downtime swap.*completed' {$runtime_log}; then completed=1; else completed=0; fi\n"
			. "printf '%s|applied=%s|completed=%s\\n' \"\$*\" \"\$(cat {$marker})\" \"\$completed\" >> "
			. escapeshellarg($log) . "\n"
		);
		chmod($GLOBALS['pfb']['chroot_cmd'], 0755);
	}

	private function installAppliedMarkerWatcher(): void
	{
		$sentinel = "{$this->dir}/pfb_py_reload";
		$applied = "{$this->dir}/pfb_py_reload.applied";
		file_put_contents($sentinel, "1\n");
		file_put_contents($applied, "1\n");
		$GLOBALS['pfb_test_unbound_py_sentinel_published'] = static function (string $path, int $generation) use ($sentinel, $applied): void {
			if ($path === $sentinel) {
				file_put_contents($applied, "{$generation}\n");
			}
		};
	}

	public function testDefaultDisabledBulkSwapRetainsResolverCache(): void
	{
		$log = "{$this->dir}/control.log";
		$this->installRecorder($log);
		$this->installAppliedMarkerWatcher();

		pfb_update_unbound('enabled', FALSE, FALSE);

		$this->assertSame("2\n", file_get_contents("{$this->dir}/pfb_py_reload.applied"),
			'default-disabled assertion must follow a fresh generation application');
		$runtime_log = file_get_contents($GLOBALS['pfb']['log']);
		$this->assertNotFalse($runtime_log, 'bulk update must write its successful reload path');
		$this->assertStringContainsString('[ zero-downtime swap ] completed', $runtime_log,
			'default-disabled assertion must follow a completed data swap');
		$lines = file_exists($log) ? (file($log, FILE_IGNORE_NEW_LINES) ?: []) : [];
		$this->assertSame([], $lines,
			'default-disabled bulk cache clearing must retain Unbound cache after a successful swap');
	}

	/** Earlier versions kept the patch in the Resolver's folder: one left there is not used. */
	public function testAPatchInTheFormerFolderIsNotUsedAndTheSwapGoesOn(): void
	{
		$this->installRecorder("{$this->dir}/control.log");
		$this->installAppliedMarkerWatcher();
		file_put_contents("{$this->dir}/unbound.tmp", "server:\n\tverbosity: 1\n");

		pfb_update_unbound('enabled', FALSE, FALSE);

		$this->assertSame("python-script: pfb_unbound.py\n", file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertStringContainsString('[ zero-downtime swap ] completed', (string) file_get_contents($GLOBALS['pfb']['log']));
	}

	/** A patch that waits means the Resolver's configuration changed: the lists are not swapped into the running one. */
	public function testAWaitingConfPatchMeansNoSwapAndNoRetry(): void
	{
		$this->installRecorder("{$this->dir}/control.log");
		$this->installAppliedMarkerWatcher();
		mkdir("{$this->dir}/resolver", 0700);
		file_put_contents("{$this->dir}/resolver/unbound.tmp", "server:\n");
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "0\n");	// not converged

		pfb_dnsbl_apply_retry();
		$this->assertSame("1\n", file_get_contents("{$this->dir}/pfb_py_reload"), 'no retry');
		pfb_reload_unbound('enabled', FALSE, TRUE);
		$this->assertStringNotContainsString('zero-downtime swap', (string) @file_get_contents($GLOBALS['pfb']['log']));

		unlink("{$this->dir}/resolver/unbound.tmp");
		pfb_dnsbl_apply_retry();
		$this->assertSame("2\n", file_get_contents("{$this->dir}/pfb_py_reload"), 'without a patch the retry runs');
	}

	/** The pass says so, does not swap the lists into the running Resolver, and goes on. */
	public function testAConfPatchThatCouldNotBeSavedIsReported(): void
	{
		$this->installRecorder("{$this->dir}/control.log");
		$this->installAppliedMarkerWatcher();
		mkdir("{$this->dir}/resolver", 0700);
		file_put_contents("{$this->dir}/resolver/unbound.tmp", "server:\n");
		unlink("{$this->dir}/unbound.conf");
		mkdir("{$this->dir}/unbound.conf/in", 0700, TRUE);	// a file cannot be renamed over it; root too

		pfb_update_unbound('enabled', FALSE, FALSE);

		$this->assertStringContainsString("DNS Resolver configuration could not be saved", (string) file_get_contents($GLOBALS['pfb']['errlog']));
		$log = (string) file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringNotContainsString('zero-downtime swap', $log);
		$this->assertStringContainsString('DNSBL update [', $log, 'the pass goes on');
	}

	/** Issue #6235: the backup an interrupted Update left is older than what pfSense wrote since. */
	public function testAFailedStartDoesNotPutBackTheBackupOfAnEarlierUpdate(): void
	{
		$conf = "server:\n\tverbosity: 2\npython-script: pfb_unbound.py\n";
		file_put_contents("{$this->dir}/unbound.conf", $conf);
		mkdir("{$this->dir}/resolver", 0700);
		file_put_contents("{$this->dir}/resolver/unbound.bk", "server:\n\tverbosity: 1\n");
		config_set_path('unbound/enable', '');
		$GLOBALS['pfb']['php'] = PHP_BINARY;
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;	// and the start in the tests fails

		pfb_update_unbound('enabled', FALSE, FALSE);

		$this->assertStringContainsString('DNSBL enabled FAIL  *** Fix error(s)', (string) file_get_contents($GLOBALS['pfb']['errlog']), 'before: the start failed');
		$this->assertSame($conf, file_get_contents("{$this->dir}/unbound.conf"));
	}

	/** Only a regular file is the marker; anything else of that name is removed and asks for no reload. */
	public function testAReloadMarkerThatIsNoRegularFileIsRemoved(): void
	{
		$this->installRecorder("{$this->dir}/control.log");
		$this->installAppliedMarkerWatcher();
		posix_mkfifo("{$this->dir}/pfb_dnsbl.reload", 0600);

		pfb_update_unbound('enabled', FALSE, FALSE);

		$this->assertFalse(file_exists("{$this->dir}/pfb_dnsbl.reload"));
		$this->assertStringContainsString('[ zero-downtime swap ] completed', (string) file_get_contents($GLOBALS['pfb']['log']));
	}

	public function testEnabledBulkSwapFlushesOnlyAfterAppliedGeneration(): void
	{
		$log = "{$this->dir}/control.log";
		$this->installRecorder($log);
		$this->installAppliedMarkerWatcher();
		$GLOBALS['pfb']['dnsbl_cache_flush'] = PfbToggle::On;
		$this->assertTrue(pfb_unbound_py_mode_active(), 'test setup must enable live Python mode');
		$this->assertTrue(pfb_unbound_py_swap_fits_ram(), 'test setup must allow the data swap');
		$this->assertTrue(is_process_running('unbound'), 'test setup must keep Unbound running');

		pfb_update_unbound('enabled', FALSE, FALSE);

		$this->assertSame("2\n", file_get_contents("{$this->dir}/pfb_py_reload.applied"),
			'cache flush must follow a fresh generation application');
		$lines = file($log, FILE_IGNORE_NEW_LINES);
		$this->assertNotFalse($lines, 'bulk update must invoke the configured control command');
		$this->assertSame(['flush_zone +c .|applied=2|completed=1'], $lines,
			'full cache flush must be issued by the bulk caller after the applied marker is live');
	}

	public function testRestartFallbackDoesNotBulkFlushCache(): void
	{
		$log = "{$this->dir}/control.log";
		$this->installRecorder($log);
		$GLOBALS['pfb']['dnsbl_cache_flush'] = PfbToggle::On;
		$checks = 0;
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		$GLOBALS['pfb_test_process_running']['unbound'] = static function () use (&$checks): bool {
			$checks++;
			return in_array($checks, [1, 3, 5], TRUE);
		};

		pfb_update_unbound('enabled', FALSE, FALSE);

		$this->assertStringContainsString('RAM-constrained box', file_get_contents($GLOBALS['pfb']['log']) ?: '',
			'low-RAM data update must take the restart fallback');
		$lines = file_exists($log) ? (file($log, FILE_IGNORE_NEW_LINES) ?: []) : [];
		$commands = implode('\n', $lines);
		$this->assertStringNotContainsString('flush_zone +c .', $commands,
			'a failed data swap must not issue the post-load bulk flush');
	}
}
