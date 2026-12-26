<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * ADR-61 Phase 3 (+ #998 follow-up) — DNSBL-side sync-status writer/clearer pairs.
 *
 * The apply-stage decision (pfb_dnsbl_apply_ledger_update(), built on
 * pfb_dnsbl_converged()) is tested directly for the open/close/refresh
 * contract, and separately end-to-end through the REAL pfb_reload_unbound()
 * to prove its swap-not-confirmed restart-fallback path reaches the shared
 * tail and converges (ADR SS1.3: "NOT an error: fail-safe by design"). That
 * the three restart-fallback branches never call a ledger function directly
 * is a SEPARATE, source-inspection-only invariant (the tail's write is
 * deterministic/idempotent-by-key, so no end-state assertion can prove it) --
 * see testRestartFallbackBranchesNeverCallLedgerFunctionsDirectly. The
 * feed-download pair (pfb_dnsbl_download_ledger_update()) mirrors the IP
 * side's PfbSyncStatusIpWritersTest Pair 1.
 *
 * Functions under test:
 *   pfb_dnsbl_apply_ledger_update(): void
 *   pfb_reload_unbound(...) -- the zero-downtime swap + restart-fallback paths.
 *   pfb_dnsbl_download_ledger_update(bool $download_ok, string $item, string $message,
 *                                      string $ledger_dir): void
 */
#[CoversFunction('pfb_dnsbl_apply_ledger_update')]
#[CoversFunction('pfb_reload_unbound')]
#[CoversFunction('pfb_dnsbl_download_ledger_update')]
final class PfbSyncStatusDnsblWritersTest extends TestCase
{
	private string $dir;

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $savedPfb = [];

	/** @var array<string,mixed> saved $GLOBALS['g'] keys */
	private array $savedG = [];

	/** @var array<string,mixed> saved $GLOBALS['config'] keys */
	private array $savedConfig = [];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_sync_status_dnsbl_writers_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);

		foreach (['dnsbldir', 'dbdir', 'dnsbl_file', 'unbound_py_count', 'unbound_py_sources', 'chroot_cmd',
			  'dnsbl_python_unmount', 'log', 'errlog', 'php'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : false;
		}
		foreach (['varrun_path'] as $k) {
			$this->savedG[$k] = array_key_exists($k, $GLOBALS['g'] ?? []) ? $GLOBALS['g'][$k] : false;
		}
		foreach (['unbound'] as $k) {
			$this->savedConfig[$k] = array_key_exists($k, $GLOBALS['config'] ?? []) ? $GLOBALS['config'][$k] : false;
		}

		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dbdir']    = $this->dir;
		mkdir("{$this->dir}/resolver", 0700);
		$GLOBALS['pfb']['log']      = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']   = "{$this->dir}/error.log";
		$GLOBALS['pfb']['php']      = PHP_BINARY;
		$GLOBALS['pfb_test_process_running'] = ['unbound' => TRUE];
	}

	protected function tearDown(): void
	{
		// dnsbldir may have been chmod'd read-only by testRestartFallback... --
		// restore write permission BEFORE cleanup can unlink anything inside it.
		@chmod($this->dir, 0777);

		foreach ($this->savedPfb as $k => $prev) {
			if ($prev === false) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		$this->savedPfb = [];
		foreach ($this->savedG as $k => $prev) {
			if ($prev === false) {
				unset($GLOBALS['g'][$k]);
			} else {
				$GLOBALS['g'][$k] = $prev;
			}
		}
		$this->savedG = [];
		unset($GLOBALS['pfb_test_process_running'], $GLOBALS['pfb_test_swap_wait_s'],
			$GLOBALS['pfb_test_valid_pids'], $GLOBALS['pfb_test_sigkillbypid_calls'],
			$GLOBALS['pfb_test_sigkillbypid_effect'], $GLOBALS['pfb_test_sigkillbyname_calls'],
			$GLOBALS['pfb_test_sigkillbyname_effect']);
		// Restore rather than unset: the bootstrap may own config['unbound'], and
		// deleting it made every later test order-dependent.
		foreach ($this->savedConfig as $k => $prev) {
			if ($prev === false) {
				unset($GLOBALS['config'][$k]);
			} else {
				$GLOBALS['config'][$k] = $prev;
			}
		}
		$this->savedConfig = [];

		rmdir_recursive($this->dir);
	}

	/** The swap's RAM gate sizes the published lists, so a swap needs a readable manifest. */
	private function publishEmptyManifest(): void
	{
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{"feeds":[]}');
	}

	private function writeSentinel(int $gen): void
	{
		file_put_contents("{$this->dir}/pfb_py_reload", "{$gen}\n");
	}

	private function writeApplied(int $gen): void
	{
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "{$gen}\n");
	}

	private function writeUnboundConf(bool $referencesPfbUnbound): void
	{
		$body = $referencesPfbUnbound ? "python-script: \"/var/unbound/pfb_unbound.py\"\n" : "no python here\n";
		file_put_contents("{$this->dir}/unbound.conf", $body);
	}

	// -----------------------------------------------------------------------
	// pfb_dnsbl_apply_ledger_update() -- open/close/refresh
	// -----------------------------------------------------------------------

	public function testNotConvergedOpensEntry(): void
	{
		// No unbound.conf at all -> pfb_dnsbl_converged() is FALSE.
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;

		pfb_dnsbl_apply_ledger_update();

		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open, 'a non-converged DNSBL apply state must open exactly one entry');
		$this->assertSame('dnsbl', $open[0]['item']);
		$this->assertSame('apply', $open[0]['stage']);
		$this->assertStringContainsString('not converged', $open[0]['message']);
	}

	public function testConvergedClosesEntry(): void
	{
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;
		pfb_dnsbl_apply_ledger_update();
		// Before-state: genuinely open first, so the close below is a real transition.
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		$this->writeUnboundConf(TRUE);
		$GLOBALS['pfb_test_process_running']['unbound'] = TRUE;
		pfb_dnsbl_apply_ledger_update();

		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a subsequent converged read must close the SAME key');
	}

	public function testNotConvergedTwiceRefreshesWithoutDuplicating(): void
	{
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;
		pfb_dnsbl_apply_ledger_update();
		pfb_dnsbl_apply_ledger_update();

		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open, 'two consecutive non-converged reads must refresh, never duplicate');
	}

	// -----------------------------------------------------------------------
	// pfb_dnsbl_download_ledger_update() -- feed download fail/success (#998)
	// -----------------------------------------------------------------------

	public function testDnsblDownloadFailureOpensEntry(): void
	{
		pfb_dnsbl_download_ledger_update(FALSE, 'DNSBL_Example', '[ DNSBL_Example - Example ] Download FAIL', $this->dir);

		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open, 'a DNSBL download failure must open exactly one entry');
		$this->assertSame('dnsbl', $open[0]['facility']);
		$this->assertSame('DNSBL_Example', $open[0]['item']);
		$this->assertSame('download', $open[0]['stage']);
		$this->assertStringContainsString('Download FAIL', $open[0]['message']);
	}

	public function testDnsblDownloadSuccessClosesEntry(): void
	{
		pfb_dnsbl_download_ledger_update(FALSE, 'DNSBL_Example', 'Download FAIL', $this->dir);
		// Before-state: the entry is genuinely open first, so the success close
		// below is a real transition, not a no-op that happens to leave zero entries.
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		pfb_dnsbl_download_ledger_update(TRUE, 'DNSBL_Example', '', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a paired download success must close the SAME key');
	}

	public function testDnsblDownloadFailureTwiceRefreshesWithoutDuplicating(): void
	{
		pfb_dnsbl_download_ledger_update(FALSE, 'DNSBL_Example', 'HTTP 404', $this->dir);
		pfb_dnsbl_download_ledger_update(FALSE, 'DNSBL_Example', 'HTTP 500', $this->dir);

		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open, 'two consecutive failures on the SAME item must refresh, never duplicate');
		$this->assertSame('HTTP 500', $open[0]['message'], 'message must be the LATEST refresh');
	}

	public function testDnsblDownloadCallSitesKeyOnTheAliasNotTheHeader(): void
	{
		// Regression pin (mirrors PfbSyncStatusIpWritersTest): the widget's deep-link
		// recognition matches only the pfB_/DNSBL_-prefixed $alias, never $header, so
		// keying on $header would silently drop the link for every entry. The DNSBL
		// download loop has no PHPUnit harness of its own (too heavy to invoke), so
		// this pins the exact call-site argument via source inspection.
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertNotSame('', $source, 'pfblockerng_apply.inc must be readable');

		$this->assertMatchesRegularExpression(
			'/pfb_download_ledger_failure\(\x27dnsbl\x27, \$alias,/',
			$source,
			'the DNSBL download-fail call must key on $alias, not $header, or the widget deep link breaks'
		);
		$this->assertMatchesRegularExpression(
			'/pfb_download_ledger_close_if_clean\(\x27dnsbl\x27, \$alias, \$pfb_dl_failed,/',
			$source,
			'the paired success-close call must key on the SAME $alias for symmetry'
		);
	}

	/**
	 * Issue #1048: source-inspection pin -- the per-row download loop must never
	 * close the ledger entry directly from a row's success branch (that let a
	 * later feed's success mask an earlier feed's still-open failure); the close
	 * must be gated by the once-per-alias-pass $pfb_dl_failed flag instead. RED on
	 * pre-fix code: the per-row close call is present, the gated call is absent.
	 */
	public function testDnsblDownloadCloseFiresOncePerAliasPassNotPerRow(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertNotSame('', $source, 'pfblockerng_apply.inc must be readable');

		$this->assertSame(1, substr_count($source, "pfb_download_ledger_close_if_clean('dnsbl', \$alias, \$pfb_dl_failed, \$pfb['dbdir']);"),
			'the DNSBL loop must close its ledger exactly once after the alias pass');
		$this->assertSame(1, substr_count($source, "pfb_dnsbl_download_ledger_update(TRUE, \$alias,"),
			'only the shared close helper may call the DNSBL ledger close');
	}

	/**
	 * Mirrors the row-loop's per-alias-pass contract (issue #1048): the FALSE
	 * (open) ledger call fires per failing row, and the TRUE (close) call fires
	 * ONCE after all rows -- iff none failed. Drives the REAL production ledger
	 * helper in the exact call pattern the fixed loop now follows (the loop
	 * itself has no PHPUnit harness -- too heavy to invoke, see the class
	 * docblock -- so this is the primary functional proof of the contract,
	 * supplemented by the source-inspection pin above).
	 *
	 * @param bool[] $rowOutcomes TRUE = row succeeded, FALSE = row failed, in order.
	 */
	private function runDnsblAliasPass(string $alias, array $rowOutcomes): void
	{
		$failed = FALSE;
		foreach ($rowOutcomes as $i => $ok) {
			if (!$ok) {
				$failed = TRUE;
				pfb_download_ledger_failure('dnsbl', $alias, "row{$i}", $this->dir);
			}
		}
		pfb_download_ledger_close_if_clean('dnsbl', $alias, $failed, $this->dir);
	}

	public function testAliasPassFailThenSucceedLeavesEntryOpen(): void
	{
		$this->runDnsblAliasPass('DNSBL_Example', [FALSE, TRUE]);

		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a failing row followed by a succeeding sibling row must leave the entry OPEN -- a per-row close would mask this'
		);
	}

	public function testAliasPassSucceedThenFailLeavesEntryOpen(): void
	{
		$this->runDnsblAliasPass('DNSBL_Example', [TRUE, FALSE]);

		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a succeeding row followed by a failing sibling row must leave the entry OPEN'
		);
	}

	public function testAliasPassAllSuccessMultiFeedClosesEntry(): void
	{
		// Before-state: genuinely open first, so the close below is a real transition.
		$this->runDnsblAliasPass('DNSBL_Example', [FALSE]);
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		$this->runDnsblAliasPass('DNSBL_Example', [TRUE, TRUE, TRUE]);

		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'an all-success multi-feed pass must close the entry'
		);
	}

	public function testAliasPassSingleFeedFailOpensEntry(): void
	{
		$this->runDnsblAliasPass('DNSBL_Example', [FALSE]);

		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a single-feed alias with one failing row must open the entry'
		);
	}

	public function testAliasPassSingleFeedSuccessClosesEntry(): void
	{
		// Before-state: genuinely open first (regression pin for the pre-#1048 behaviour).
		$this->runDnsblAliasPass('DNSBL_Example', [FALSE]);
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		$this->runDnsblAliasPass('DNSBL_Example', [TRUE]);

		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a single-feed alias with its one row succeeding must close the entry (regression)'
		);
	}

	public function testAliasPassAllReusedClosesPreviouslyOpenEntry(): void
	{
		// Before-state: genuinely open first.
		$this->runDnsblAliasPass('DNSBL_Example', [FALSE]);
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		// An all-reused pass makes ZERO ledger calls inside the loop (no row ever
		// hits the download branch) -- $pfb_dl_failed stays FALSE the whole pass,
		// so the post-loop close still fires.
		$this->runDnsblAliasPass('DNSBL_Example', []);

		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'an all-reused pass (zero download attempts) must still close a previously-open entry'
		);
	}

	// -----------------------------------------------------------------------
	// pfb_reload_unbound() end-to-end -- restart-fallback reaches a converged tail
	// -----------------------------------------------------------------------

	/**
	 * Drives the REAL swap-not-confirmed -> restart-fallback branch (dnsbldir
	 * made read-only, so the sentinel flip itself fails) through to the
	 * shared tail, exactly as a genuine stuck watcher would. Proves ONLY:
	 * the shared ledger tail runs exactly once and records the REAL final
	 * convergence outcome once Unbound is back up.
	 *
	 * Does NOT prove the fallback branch itself never calls a ledger
	 * function: the tail's write is deterministic/idempotent-by-key (see
	 * testConvergedClosesEntry / testNotConvergedTwiceRefreshesWithoutDuplicating),
	 * so it unconditionally overwrites the (dnsbl,dnsbl,apply) key regardless
	 * of what ran earlier in the same call -- a stray open() inside the
	 * fallback branch would be silently masked here. See
	 * testRestartFallbackBranchesNeverCallLedgerFunctionsDirectly for that
	 * invariant, pinned by source inspection instead.
	 */
	public function testRestartFallbackPathReachesTailWithConvergedState(): void
	{

		$writable = sys_get_temp_dir() . '/pfb_dnsbl_writable_' . getmypid() . '_' . uniqid();
		mkdir($writable, 0777, TRUE);

		$this->writeUnboundConf(TRUE);
		$GLOBALS['pfb']['dnsbl_file']           = "{$writable}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count']     = "{$writable}/unbound_py_count";
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "10");
		$GLOBALS['pfb']['chroot_cmd']            = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount']  = FALSE;
		$GLOBALS['g']['varrun_path']             = $writable;

		$GLOBALS['config']['unbound'] = ['python' => 'on', 'python_script' => 'pfb_unbound'];

		// dnsbldir read-only: reads (unbound.conf, sentinel/applied) still work, but
		// pfb_unbound_py_atomic_write()'s rename() into it fails -> flip_sentinel()
		// returns FALSE -> the "sentinel flip failed" fallback fires (near-instant,
		// no 30s poll -- unlike the wait_applied-timeout sibling branch).
		chmod($this->dir, 0555);

		// The resolver is up around this restart fallback but down at every stop check.
		// This keeps the fixture stable as the stop implementation gains checks of its own.
		$GLOBALS['pfb_test_process_running']['unbound'] = static function (): bool {
			foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
				if (($frame['function'] ?? '') === 'pfb_stop_start_unbound') {
					return FALSE;
				}
			}
			return TRUE;
		};

		$ledger_calls = 0;
		try {
			$ledger_calls = pfb_test_as_unprivileged(function (): int {
				$ledger_calls = 0;
				pfb_reload_unbound('enabled', FALSE, TRUE, static function () use (&$ledger_calls): bool {
					$ledger_calls++;
					return pfb_dnsbl_apply_ledger_update();
				});
				return $ledger_calls;
			}, [$this->dir, $writable]);
		} finally {
			chmod($this->dir, 0777);
			foreach (glob("{$writable}/*") ?: [] as $file) {
				@unlink($file);
			}
			@rmdir($writable);
		}

		$this->assertSame(1, $ledger_calls,
			'the restart fallback must reach the shared ledger tail exactly once');
		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a swap-not-confirmed restart-fallback that ultimately converges must not leave a dnsbl apply entry open');
	}

	/**
	 * A failed bounded start is still the existing recovery event: restore the
	 * last-known-good config, retry exactly once, then leave apply explicitly open.
	 */
	public function testRestartFailurePreservesRollbackRetryAndApplyLedger(): void
	{
		$newConfig = "server:\n\tmodule-config: \"python validator iterator\"\n";
		$oldConfig = "server:\n\tmodule-config: \"validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/resolver/unbound.bk", $oldConfig);
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['chroot_cmd'] = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;

		$startLog = (string) $GLOBALS['pfb_test_unbound_start_log'];
		$before = file_exists($startLog) ? count(file($startLog, FILE_IGNORE_NEW_LINES) ?: []) : 0;
		$ledgerCalls = 0;

		pfb_reload_unbound('enabled', FALSE, FALSE,
			static function () use (&$ledgerCalls): bool {
				$ledgerCalls++;
				return pfb_dnsbl_apply_ledger_update();
			});

		$after = count(file($startLog, FILE_IGNORE_NEW_LINES) ?: []);
		$this->assertSame($before + 2, $after,
			'a non-zero start must still make the original attempt plus exactly one recovery retry');
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/unbound.conf"),
			'the retry must run only after restoring the last-known-good resolver config');
		$this->assertSame($newConfig, file_get_contents("{$this->dir}/unbound.conf.error"),
			'the failed candidate config must remain observable for diagnosis');
		$this->assertFileDoesNotExist("{$this->dir}/resolver/unbound.bk", 'the backup is used once');
		$this->assertSame(1, $ledgerCalls,
			'the failed retry path must still reach the shared apply-ledger tail exactly once');
		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open,
			'a resolver that is still down after retry must leave one explicit apply entry open');
		$this->assertSame('apply', $open[0]['stage']);
	}

	/** The backup is the one in the package's folder; the failed conf is kept as a new file. */
	public function testRestartFailureUsesTheBackupInThePackagesFolderAndKeepsTheFailedConfAsANewFile(): void
	{
		$conf = "server:\n\tmodule-config: \"python validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $conf);
		file_put_contents("{$this->dir}/other", "server:\n\tverbosity: 1\n");
		copy("{$this->dir}/other", "{$this->dir}/unbound.bk");	// where earlier versions kept it
		file_put_contents("{$this->dir}/target", 'UNTOUCHED');
		symlink("{$this->dir}/target", "{$this->dir}/unbound.conf.error");
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['chroot_cmd'] = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;

		pfb_reload_unbound('enabled', FALSE, FALSE, static fn (): bool => TRUE);

		$this->assertSame($conf, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame('UNTOUCHED', file_get_contents("{$this->dir}/target"));
		$this->assertFalse(is_link("{$this->dir}/unbound.conf.error"));
		$this->assertSame($conf, file_get_contents("{$this->dir}/unbound.conf.error"));
	}

	/** @return array<string, array{callable(string, string): bool}> how unbound.conf is made in a folder that has a file "other" */
	public static function unusableConfs(): array
	{
		return [
			'a FIFO'        => [static fn (string $other, string $conf): bool => posix_mkfifo($conf, 0600)],
			'a link'        => [static fn (string $other, string $conf): bool => symlink($other, $conf)],
			'a second name' => [static fn (string $other, string $conf): bool => link($other, $conf)],
		];
	}

	/**
	 * The copy for diagnosis is made only of the regular file Unbound was started from.
	 *
	 * @param callable(string, string): bool $make
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('unusableConfs')]
	public function testRestartFailureKeepsNoCopyOfAnotherKindOfFile(callable $make): void
	{
		file_put_contents("{$this->dir}/other", 'OTHER');
		$make("{$this->dir}/other", "{$this->dir}/unbound.conf");
		file_put_contents("{$this->dir}/resolver/unbound.bk", "server:\n");
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['chroot_cmd'] = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;

		pfb_reload_unbound('enabled', FALSE, FALSE, static fn (): bool => TRUE);

		$this->assertFileDoesNotExist("{$this->dir}/unbound.conf.error");
		$this->assertSame("server:\n", file_get_contents("{$this->dir}/unbound.conf"), 'the backup is back');
		$this->assertSame('OTHER', file_get_contents("{$this->dir}/other"));
	}

	/** @return array<string, array{string}> */
	public static function noConfigurations(): array
	{
		return ['an empty file' => [''], 'the file that keeps the name' => ["include: /nonexistent/unbound.conf\n"]];
	}

	/** Unbound would start with an empty file, on its defaults. The configuration that failed stays instead. */
	#[\PHPUnit\Framework\Attributes\DataProvider('noConfigurations')]
	public function testRestartFailureUsesNoBackupThatIsNoConfiguration(string $backup): void
	{
		$conf = "server:\n\tmodule-config: \"python validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $conf);
		file_put_contents("{$this->dir}/resolver/unbound.bk", $backup);
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['chroot_cmd'] = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;

		pfb_reload_unbound('enabled', FALSE, FALSE, static fn (): bool => TRUE);

		$this->assertSame($conf, file_get_contents("{$this->dir}/unbound.conf"));
	}

	/** A file with a second name is not the backup the pass wrote. */
	public function testRestartFailureUsesNoBackupWithASecondName(): void
	{
		$conf = "server:\n\tmodule-config: \"python validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $conf);
		file_put_contents("{$this->dir}/other", "server:\n");
		link("{$this->dir}/other", "{$this->dir}/resolver/unbound.bk");
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['chroot_cmd'] = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;

		pfb_reload_unbound('enabled', FALSE, FALSE, static fn (): bool => TRUE);

		$this->assertSame($conf, file_get_contents("{$this->dir}/unbound.conf"));
	}

	/**
	 * The only reachable control call on these failure paths is confirmation.
	 */
	private static function confirmRecorderCmd(string $probe): string
	{
		return '/usr/bin/touch ' . escapeshellarg($probe) . ' ;:';
	}

	/**
	 * issue #3094: a stop that could not be completed is NOT a broken unbound.conf.
	 *
	 * pfb_stop_start_unbound() refuses to start a second resolver when the daemon
	 * survives TERM and KILL (#3055). The caller used to read any non-zero retval as
	 * "the generated config is bad" and respond by saving unbound.conf aside as
	 * .error, restoring the previous config from unbound.bk, printing "Fix error(s)
	 * and a Force Reload required!", and retrying the whole restart. None of that is
	 * right here: the config was never the problem, there is nothing for the user to
	 * fix, and the retry cannot succeed where the refusal already stood -- and the
	 * daemon still answering is the OLD one, so the confirm block must not credit it.
	 */
	public function testStopFailureNeitherRollsBackNorRetriesNorCreditsTheOldDaemon(): void
	{
		$newConfig = "server:\n\tmodule-config: \"python validator iterator\"\n";
		$oldConfig = "server:\n\tmodule-config: \"validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/resolver/unbound.bk", $oldConfig);
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;

		// The confirm block is the only caller of chroot_cmd on this path, so a recorder
		// here is a direct spy on whether it ran at all (leg 3 row 8: skipping it was
		// previously unasserted -- reverting the guard left every test green).
		$confirmProbe = "{$this->dir}/confirm_ran";
		$GLOBALS['pfb']['chroot_cmd'] = self::confirmRecorderCmd($confirmProbe);

		// The daemon outlives both budgets, so the stop refuses: this is the #3055 path.
		$GLOBALS['pfb_test_process_running']['unbound'] = TRUE;
		$GLOBALS['pfb_test_sigkillbyname_calls'] = array();

		$startLog = (string) $GLOBALS['pfb_test_unbound_start_log'];
		$before = file_exists($startLog) ? count(file($startLog, FILE_IGNORE_NEW_LINES) ?: []) : 0;

		pfb_reload_unbound('enabled', FALSE, FALSE,
			static fn (): bool => pfb_dnsbl_apply_ledger_update());

		$after = file_exists($startLog) ? count(file($startLog, FILE_IGNORE_NEW_LINES) ?: []) : 0;
		// This pins the callee's own guard (it returns before its start section). It does
		// NOT see a caller-side retry -- a retried refusal refuses again and never reaches
		// that section either, so the count is unchanged. The KILL count below is what
		// catches a retry; both are kept because they fail on different regressions.
		$this->assertSame($before, $after,
			'a refused stop must reach no start section at all');

		// A retry would call pfb_stop_start_unbound() a second time, and each call reaches
		// one KILL. Count KILL separately now that a missing pidfile also receives TERM.
		$this->assertSame(array(array('unbound', 'TERM'), array('unbound', 'KILL')),
			$GLOBALS['pfb_test_sigkillbyname_calls'],
			'a refused stop must attempt one TERM and one KILL in order');
		$kills = array_filter($GLOBALS['pfb_test_sigkillbyname_calls'],
			static fn(array $call): bool => $call[1] === 'KILL');
		$this->assertCount(1, $kills,
			'exactly one KILL proves the caller did not retry the refused stop');

		$this->assertFileDoesNotExist($confirmProbe,
			'the confirm block must not run for a refused stop: the process still answering '
			. 'is the daemon we failed to replace, so crediting it would report success');
		// That absence is only evidence if THIS test's recorder could have fired. An
		// unwritable probe path would satisfy the assertion above while proving nothing,
		// so fire it by hand now and require the file to appear (review leg 3, round 3).
		exec($GLOBALS['pfb']['chroot_cmd'] . ' status 2>&1');
		$this->assertFileExists($confirmProbe,
			'the recorder this test relies on must be capable of creating the probe; '
			. 'otherwise the absence assertion above passes for the wrong reason');

		$this->assertSame($newConfig, file_get_contents("{$this->dir}/unbound.conf"),
			'the resolver config must survive a stop failure: it was never the fault');
		$this->assertFileDoesNotExist("{$this->dir}/unbound.conf.error",
			'no candidate config may be quarantined for a fault that is not the config');
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/resolver/unbound.bk"),
			'the last-known-good copy must be left untouched, not consumed by a false rollback');

		// "Fix error(s) and a Force Reload required!" names an action that cannot help when
		// the resolver simply would not stop, so the log must carry the real cause instead.
		$log = (string) @file_get_contents($GLOBALS['pfb']['log'])
			. (string) @file_get_contents($GLOBALS['pfb']['errlog']);
		// Pins THIS branch's own wording. 'could not be stopped' alone is also produced by
		// pfb_stop_start_unbound()'s result text, so it would survive a reword here (leg 3 row 6).
		$this->assertStringContainsString('config left unchanged', $log,
			'the caller must say the config was deliberately left alone, in its own words');
		$this->assertStringNotContainsString('Fix error(s)', $log,
			'a stop failure must not tell the operator to fix a config error that does not exist');
	}

	/**
	 * A completed failed start may coexist with an unrelated resolver another actor
	 * starts after this pass stopped its old daemon. That process is not evidence that
	 * either failed command succeeded, so the confirm control call must remain absent.
	 */
	public function testFailedStartsDoNotCreditAnUnrelatedDaemon(): void
	{
		$newConfig = "server:\n";
		$oldConfig = "server:\n\tverbosity: 1\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/resolver/unbound.bk", $oldConfig);
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;

		$confirmProbe = "{$this->dir}/confirm_ran";
		$GLOBALS['pfb']['chroot_cmd'] = self::confirmRecorderCmd($confirmProbe);
		$outside = 0;
		$GLOBALS['pfb_test_process_running']['unbound'] = static function () use (&$outside): bool {
			foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
				if (($frame['function'] ?? '') === 'pfb_stop_start_unbound') {
					return FALSE;
				}
			}
			$outside++;
			return $outside > 1;
		};
		$startLog = (string) $GLOBALS['pfb_test_unbound_start_log'];
		$before = file_exists($startLog) ? count(file($startLog, FILE_IGNORE_NEW_LINES) ?: []) : 0;

		pfb_reload_unbound('enabled', FALSE, FALSE, static fn (): bool => TRUE);

		$after = count(file($startLog, FILE_IGNORE_NEW_LINES) ?: []);
		$this->assertSame($before + 2, $after,
			'the genuine completed config failure must retain exactly one recovery retry');
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/unbound.conf"),
			'the completed config failure must still restore the last-known-good config');
		$this->assertFileDoesNotExist($confirmProbe,
			'two completed failed starts must not credit an unrelated running daemon');
	}

	// -----------------------------------------------------------------------
	// pfb_reload_unbound() -- zero-downtime swap SUCCESS early-return (issue #1024)
	// -----------------------------------------------------------------------

	/**
	 * Drives the REAL zero-downtime swap all the way to its own SUCCESS
	 * early-return (pfb_dnsbl_apply_ledger_update(); return;) -- distinct from
	 * testRestartFallbackPathReachesTailWithConvergedState, which only reaches
	 * the SHARED tail via the restart fallback. is_process_running('unbound')
	 * is called exactly twice on this path (the fast-path eligibility check,
	 * then pfb_dnsbl_converged() inside the ledger update this return makes) --
	 * any other count means the restart path (>=5 calls, see the fallback
	 * sibling above) ran instead.
	 */
	public function testZeroDowntimeSwapSuccessClosesLedgerViaEarlyReturn(): void
	{
		// Before-state: a stale dnsbl-apply entry genuinely open first (mirrors
		// testConvergedClosesEntry), so the close asserted below is a real transition.
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;
		pfb_dnsbl_apply_ledger_update();
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a stale dnsbl apply entry must exist before the zero-downtime swap under test');

		$this->writeUnboundConf(TRUE);
		$GLOBALS['pfb']['dnsbl_file']            = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count']      = "{$this->dir}/unbound_py_count";
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], '10');
		$this->publishEmptyManifest();
		$GLOBALS['pfb']['chroot_cmd']            = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount']  = FALSE;
		$GLOBALS['config']['unbound']            = ['python' => 'on', 'python_script' => 'pfb_unbound'];

		// No sentinel written yet -> flip_sentinel()'s cur=0 -> next=1; pre-write the
		// applied marker to 1 so wait_applied(1) confirms on its FIRST read, never sleeping.
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "1\n");

		// TRUE only for the two expected success-path calls -- if a regression falls
		// through to the restart path instead, is_process_running() resolves FALSE
		// immediately so pfb_stop_start_unbound()'s wait loop never real-sleeps; the
		// call-count assertion below still catches the regression.
		$calls = 0;
		$GLOBALS['pfb_test_process_running']['unbound'] = function () use (&$calls) {
			$calls++;
			return $calls <= 2;
		};

		$ledger_calls = 0;
		pfb_reload_unbound('enabled', FALSE, TRUE, static function () use (&$ledger_calls): bool {
			$ledger_calls++;
			return pfb_dnsbl_apply_ledger_update();
		});

		$this->assertSame(2, $calls,
			"the success path must call is_process_running('unbound') exactly twice (eligibility check + pfb_dnsbl_converged()); any other count means the restart path ran instead");
		$this->assertSame(1, $ledger_calls,
			'the zero-downtime success must write apply status exactly once before returning');
		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a converged zero-downtime swap must close the dnsbl apply entry via its own early return');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.sync",
			'the success early-return must clear its own daemon-suppression marker before returning');
	}

	/**
	 * issue #3200: a swap that does not confirm within its budget is IN FLIGHT, not
	 * failed. The resolver must keep serving the previous snapshot: no restart, no
	 * fall-through -- the caller is told FALSE so its cache flushes stay skipped (the
	 * new data is not live yet), the daemon-suppression marker is still cleared (#713
	 * bug 3: the alerts/#51 caller has no later clear_work_files), and the
	 * (dnsbl,dnsbl,apply) entry opens immediately so ADR-61 tick reconciliation
	 * re-publishes until the swap converges. $pfb_test_swap_wait_s of 0/negative/
	 * non-int casts falls back to PFB_DNSBL_SWAP_WAIT via the seam's <= 0 guard.
	 */
	public function testZeroDowntimeSwapTimeoutKeepsResolverServingWithoutRestart(): void
	{
		$GLOBALS['pfb_test_swap_wait_s'] = 1;

		$this->writeUnboundConf(TRUE);
		$GLOBALS['pfb']['dnsbl_file']            = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count']      = "{$this->dir}/unbound_py_count";
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], '10');
		$this->publishEmptyManifest();
		$GLOBALS['pfb']['chroot_cmd']            = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount']  = FALSE;
		$GLOBALS['g']['varrun_path']             = $this->dir;
		$GLOBALS['config']['unbound']            = ['python' => 'on', 'python_script' => 'pfb_unbound'];

		// Applied marker BEHIND the generation the flip publishes (1): the swap never
		// confirms within the 1s test budget.
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "0\n");

		// Unbound stays alive throughout: the watcher is merely slow, nothing is broken.
		$GLOBALS['pfb_test_process_running']['unbound'] = TRUE;

		$swapped = pfb_reload_unbound('enabled', FALSE, TRUE);

		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertFalse($swapped, 'an unconfirmed swap must read as not-swapped so the caller skips its cache flushes');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.sync",
			'the in-flight return must still clear its own daemon-suppression marker before returning');
		$this->assertStringNotContainsString('falling back to Unbound restart', $log,
			'slowness must never restart the resolver -- the previous snapshot keeps serving');
		$this->assertStringContainsString('swap still in flight', $log,
			'the in-flight verdict must be named in the log');
		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open,
			'the unconfirmed swap must open the (dnsbl,dnsbl,apply) entry itself, not leave that to a restart tail that must not run');
		$this->assertSame('apply', $open[0]['stage'] ?? '');
	}

	/**
	 * issue #3200: the only genuinely broken swap state is a DEAD resolver -- the
	 * reload-watcher thread lives inside Unbound, so a dead Unbound can never apply
	 * the generation. The liveness probe must break the wait on its first pass (the
	 * elapsed bound below is that liveness property: the budget must not be burned
	 * by a wait nothing could ever satisfy), and the restart tail recovers DNS.
	 */
	public function testZeroDowntimeSwapWatcherDeathRecoversViaRestart(): void
	{
		$GLOBALS['pfb_test_swap_wait_s'] = 3;

		$this->writeUnboundConf(TRUE);
		$GLOBALS['pfb']['dnsbl_file']            = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count']      = "{$this->dir}/unbound_py_count";
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], '10');
		$this->publishEmptyManifest();
		$GLOBALS['pfb']['chroot_cmd']            = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount']  = FALSE;
		$GLOBALS['g']['varrun_path']             = $this->dir;
		$GLOBALS['config']['unbound']            = ['python' => 'on', 'python_script' => 'pfb_unbound'];

		file_put_contents("{$this->dir}/pfb_py_reload.applied", "0\n");

		// Unbound is UP at the fast-path eligibility check, then GONE: the watcher
		// died inside the swap, so nothing will ever apply the published generation.
		$calls = 0;
		$GLOBALS['pfb_test_process_running']['unbound'] = static function () use (&$calls): bool {
			$calls++;
			return $calls === 1;
		};

		$started = microtime(TRUE);
		$swapped = pfb_reload_unbound('enabled', FALSE, TRUE);
		$elapsed = microtime(TRUE) - $started;

		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertFalse($swapped, 'the restart fallback keeps the FALSE contract');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.sync",
			'the restart fall-through must clear the daemon-suppression marker before the shared tail');
		$this->assertStringContainsString('recovering via restart', $log,
			'a dead resolver during a swap must be named as the restart trigger');
		$this->assertLessThan(2.0, $elapsed,
			'the liveness probe must break the wait on its first pass -- a dead watcher can never apply the generation');
	}

	public function testGenericSwapReturnsAppliedAndLeavesFullFlushToCaller(): void
	{
		$this->writeUnboundConf(TRUE);
		$GLOBALS['pfb']['dnsbl_file']            = "{$this->dir}/dnsbl_file";
		$GLOBALS['pfb']['unbound_py_count']      = "{$this->dir}/unbound_py_count";
		$GLOBALS['pfb']['chroot_cmd']            = "{$this->dir}/chroot-control-recorder";
		$GLOBALS['pfb']['dnsbl_python_unmount']  = FALSE;
		$GLOBALS['config']['unbound']            = ['python' => 'on', 'python_script' => 'pfb_unbound'];
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], '10');
		$this->publishEmptyManifest();
		$this->writeApplied(1);

		$commands = "{$this->dir}/control-commands.log";
		$marker = escapeshellarg("{$this->dir}/pfb_py_reload.applied");
		file_put_contents(
			$GLOBALS['pfb']['chroot_cmd'],
			"#!/bin/sh\nprintf '%s|applied=%s\\n' \"\$*\" \"\$(cat {$marker})\" >> " . escapeshellarg($commands) . "\n"
		);
		chmod($GLOBALS['pfb']['chroot_cmd'], 0755);

		$calls = 0;
		$GLOBALS['pfb_test_process_running']['unbound'] = function () use (&$calls) {
			$calls++;
			return $calls <= 2;
		};

		$swapped = pfb_reload_unbound('enabled', FALSE, TRUE);

		$this->assertSame(2, $calls, 'bulk apply must return through the zero-downtime success path');
		$this->assertTrue($swapped, 'successful applied-generation swap must return TRUE to its bulk caller');
		$this->assertSame(
			[],
			file_exists($commands) ? file($commands, FILE_IGNORE_NEW_LINES) : [],
			'generic reload must leave the full-cache policy to its bulk caller'
		);
	}

	// -----------------------------------------------------------------------
	// pfb_reload_unbound() -- non-'enabled' mode closes via the else branch (issue #1024)
	// -----------------------------------------------------------------------

	/**
	 * Drives the shared tail's ELSE branch (mode != 'enabled' -> a direct
	 * pfb_sync_status_close(), never pfb_dnsbl_apply_ledger_update()) with a
	 * state that stays NON-converged even after the call (is_process_running
	 * FALSE throughout, no unbound.conf) -- proving the close happens because
	 * mode != 'enabled', not because convergence happened to be met.
	 */
	public function testDisabledModeClosesLedgerEntryViaElseBranchRegardlessOfConvergence(): void
	{
		// Before-state: a stale dnsbl-apply entry genuinely open first (mirrors
		// testNotConvergedOpensEntry), so the close below is a real transition.
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;
		pfb_dnsbl_apply_ledger_update();
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a stale dnsbl apply entry must exist before the disabled-mode call under test');

		$GLOBALS['g']['varrun_path']            = $this->dir;
		$GLOBALS['pfb']['chroot_cmd']            = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount']  = FALSE;
		// is_process_running('unbound') stays FALSE for the whole call and no unbound.conf
		// is ever written -- pfb_dnsbl_converged() would read FALSE too, but mode !=
		// 'enabled' means it is never even reached on this path (confirmed by source read).

		pfb_reload_unbound('disabled', FALSE);

		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a disabled-mode reload must close the dnsbl apply entry via the unconditional else branch, even though the state never converged');
	}
}
