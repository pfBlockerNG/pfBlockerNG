<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- the package's pages and the apply read-modify-write config.xml. Each works on the copy of config.xml it read when its
 * process started, and pfSense's write_config() writes that copy back whole, so the later writer erases whatever the earlier one wrote.
 * They therefore take ONE named, bounded pfSense lock (pfb_dns_config_lock(): try_lock() gives up after a hard cap, never waits for
 * ever) and read config.xml afresh once they hold it. Intent pinned here: the helper hands back the lock only with config.xml read
 * afresh under it, never reads without it, and lets go of a lock whose fresh read failed.
 *
 * The lock and the config re-read are the pfsense_doubles.php doubles: try_lock() records every attempt and models
 * a lock that is not reentrant, config_read_file() runs a hook standing in for what another process wrote.
 */
#[CoversFunction('pfb_dns_config_lock')]
final class DnsProxyConfigLockTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const DOUBLE_GLOBALS = ['pfb_test_lock_events', 'pfb_test_lock_held', 'pfb_test_try_lock_fail', 'pfb_test_config_read_hook',
		'pfb_test_config_read_fails', 'pfb_test_config_read_calls', 'pfb_test_config_read_lock_held', 'pfb_test_write_config_hook', 'pfb_test_write_config_result',
		'pfb_test_write_config_calls', 'pfb_test_file_notices', 'pfb_test_service_calls', 'pfb_test_service_hook', 'pfb_test_valid_pids', 'pfb_test_rcfiles', 'pfb_test_rcfile_writes',
		'pfb_test_mwexec', 'pfb_test_mwexec_hook', 'pfb_test_rcfile_dir', 'pfb_test_core_call'];

	private string $tmp;
	private bool $hadPfb = FALSE;
	private bool $hadConfig = FALSE;
	private array $originalPfb = [];
	private array $originalConfig = [];

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->originalConfig = $GLOBALS['config'] ?? [];
		foreach (self::DOUBLE_GLOBALS as $name) {
			unset($GLOBALS[$name]);
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_proxy_lock_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'logdir' => $this->tmp,
			'log'    => "{$this->tmp}/pfb.log",
			'errlog' => "{$this->tmp}/pfb.err",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE); // Core's script, which pfB-DNS's start and stop rewrite (#4303)
		file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n");
	}

	protected function tearDown(): void
	{
		$this->clearProxyFiles();
		foreach (self::DOUBLE_GLOBALS as $name) {
			unset($GLOBALS[$name]);
		}
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->originalConfig;
		} else {
			unset($GLOBALS['config']);
		}
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->tmp);
	}

	/** @return list<array<int,mixed>> */
	private function lockEvents(): array
	{
		return $GLOBALS['pfb_test_lock_events'] ?? [];
	}

	private function lockHeld(): bool
	{
		return !empty($GLOBALS['pfb_test_lock_held']);
	}

	// -----------------------------------------------------------------------
	// The shared lock helper
	// -----------------------------------------------------------------------

	public function testTheLockHelperReturnsTheHandleAfterAFreshReadAndNullWithoutReadingWhenTheLockIsTaken(): void
	{
		// When the lock is free
		$key = pfb_dns_config_lock();

		// Then it returns the handle with config.xml read afresh under it
		$this->assertIsResource($key);
		$this->assertTrue($this->lockHeld());
		$this->assertSame([TRUE], $GLOBALS['pfb_test_config_read_lock_held']);
		unlock($key);

		// When another process holds it
		unset($GLOBALS['pfb_test_config_read_calls'], $GLOBALS['pfb_test_config_read_lock_held']);
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$taken = pfb_dns_config_lock();

		// Then it returns NULL and reloads nothing: this process's copy is not replaced by a read made without the lock
		$this->assertNull($taken);
		$this->assertSame([], $GLOBALS['pfb_test_config_read_calls'] ?? []);
	}

	public function testTheLockHelperLetsGoAndReturnsNullWhenTheFreshReadFails(): void
	{
		// Given config.xml cannot be parsed afresh: this process would be left holding its stale copy
		$GLOBALS['pfb_test_config_read_fails'] = TRUE;

		// When the lock is asked for while it is free
		$key = pfb_dns_config_lock();

		// Then the caller gets NULL, as for a lock that stayed taken, and the lock it did take was released
		$this->assertNull($key);
		$this->assertSame(['try_lock', 'unlock'], array_column($this->lockEvents(), 0), 'one bounded attempt, then its release');
		$this->assertFalse($this->lockHeld());
	}
}
