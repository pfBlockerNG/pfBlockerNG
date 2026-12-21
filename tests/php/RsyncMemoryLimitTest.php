<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5279 — the RSync feed transfer runs with no memory limit.
 *
 * pfb_rsync_transfer_cmd() bounds what rsync writes (ulimit -f) and how long it
 * runs (timeout(1)), but rsync holds the whole file list it receives in memory
 * before it writes anything, so neither bound applies to that list. The transfer
 * must run under an address-space limit (ulimit -v) that rsync and every process
 * it forks inherit, far above what a one-file feed needs: a transfer that needs
 * more than that fails like any other rsync failure, and the feed keeps its list.
 *
 * Every row drives the REAL pfb_download() rsync branch against an rsync double
 * (a sh script injected through $pfb['rsync_bin'], as RsyncWallDeadlineTest
 * does). The double marks that it ran, so a site that never spawns it fails at
 * that marker instead of passing on an unrelated failure.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_rsync_transfer_cmd')]
final class RsyncMemoryLimitTest extends TestCase
{
	/** The address-space limit the transfer runs under, in KiB as ulimit -v reports it (256 MiB). */
	private const ADDRESS_SPACE_KIB = 262144;

	/** Body the double lands (plain text the ingest gates accept). */
	private const BODY_BYTES = 2048;

	private string $workdir = '';

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var array<string,mixed> saved fixture globals (absent key = was unset) */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$workdir = tempnam(sys_get_temp_dir(), 'pfbrml');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (['config'] as $g) {
			if (array_key_exists($g, $GLOBALS)) {
				$this->savedGlobals[$g] = $GLOBALS[$g];
			}
		}
		$GLOBALS['config'] = [];
		// Documented opt-out for the resolve+pin guard (General settings
		// 'pfb_feed_internal_filter'); a local source has no host for it to vet.
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'dbdir', 'mime_types', 'timeout', 'rsync_bin'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']        = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']     = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']       = 'now';
		$GLOBALS['pfb']['dbdir']      = $workdir;
		$GLOBALS['pfb']['mime_types'] = $GLOBALS['pfb_shipped_mime_types'] ?? [];
		$GLOBALS['pfb']['timeout']    = $GLOBALS['pfb_test_timeout'];
		$GLOBALS['pfb']['rsync_bin']  = "{$workdir}/rsync-double.sh";

		putenv("PFB_RSYNC_MARK={$workdir}/double");
		$this->writeDouble("{$workdir}/rsync-double.sh");
	}

	protected function tearDown(): void
	{
		putenv('PFB_RSYNC_MARK');
		foreach ($this->saved as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach ($this->savedGlobals as $g => $prev) {
			$GLOBALS[$g] = $prev;
		}
		$this->savedGlobals = [];
		if ($this->workdir !== '' && is_dir($this->workdir)) {
			foreach ((array) glob("{$this->workdir}/*") as $f) {
				@unlink((string) $f);
			}
			rmdir($this->workdir);
		}
		$this->workdir = '';
	}

	/**
	 * The double receives the site's spawn shape (--timeout=5 SRC DST); the
	 * scenario is the basename of SRC.
	 */
	private function writeDouble(string $path): void
	{
		$script = <<<'SH'
#!/bin/sh
# Test double for the rsync feed transfer (issue #5279).
src="$2"
dst="$3"
printf 'started\n' > "${PFB_RSYNC_MARK}.started"
case "$(basename "$src")" in
limits)
	# Record the address-space limit of this process and of a process it starts,
	# as rsync starts its receiver.
	ulimit -v > "${PFB_RSYNC_MARK}.self"
	sh -c 'ulimit -v' > "${PFB_RSYNC_MARK}.child"
	;;
grow)
	# One allocation of 320 MiB, more than the limit allows, the way rsync grows
	# while it holds a file list far longer than a feed needs.
	dd if=/dev/zero of=/dev/null bs=320M count=1 2> "${PFB_RSYNC_MARK}.dd" || exit 22
	;;
*)
	exit 23
	;;
esac
dd if=/dev/zero bs=1024 count=2 2>/dev/null | tr '\0' 'A' > "$dst" || exit 23
SH;
		$this->assertNotFalse(file_put_contents($path, $script), 'the rsync double must be writable');
		$this->assertTrue(chmod($path, 0755));
	}

	private function logText(): string
	{
		return (string) @file_get_contents((string) $GLOBALS['pfb']['log']);
	}

	private function fetch(string $header, string $scenario): PfbDownloadResult
	{
		$listUrl = "{$this->workdir}/{$scenario}";
		touch($listUrl);
		return pfb_download(new PfbDownloadRequest(
			listUrl: $listUrl,
			downloadPath: "{$this->workdir}/feed",
			flex: FALSE,
			header: $header,
			format: 'rsync',
			logType: 1,
			versionType: '',
			timeout: 30,
			type: '',
			username: '',
			password: '',
			sourceInterface: FALSE,
			extraHeaders: array(),
		));
	}

	private function readMark(string $suffix): string
	{
		return trim((string) @file_get_contents("{$this->workdir}/double.{$suffix}"));
	}

	/**
	 * Scenario: an ordinary transfer runs under the memory limit.
	 *
	 * Given an rsync double that records its own address-space limit and that of
	 *   a process it starts, then lands a small plain-text body
	 * When pfb_download() fetches the feed with format 'rsync'
	 * Then the feed is published, and both processes ran under the 256 MiB limit.
	 */
	public function test_rsync_and_the_processes_it_starts_run_under_the_memory_limit(): void
	{
		$result = $this->fetch('RsyncLimits', 'limits');

		$this->assertFileExists("{$this->workdir}/double.started",
			"the site must spawn the injected rsync double through the \$pfb['rsync_bin'] seam");
		$this->assertTrue($result->success,
			'an ordinary transfer must still publish under the memory limit; log: ' . $this->logText());
		$this->assertGreaterThanOrEqual(self::BODY_BYTES, (int) @filesize("{$this->workdir}/feed.orig"),
			'the whole body must arrive as feed.orig');
		$this->assertSame((string) self::ADDRESS_SPACE_KIB, $this->readMark('self'),
			'rsync must run under the transfer\'s address-space limit (ulimit -v, KiB)');
		$this->assertSame((string) self::ADDRESS_SPACE_KIB, $this->readMark('child'),
			'a process rsync starts (its receiver) must inherit the same limit');
	}

	/**
	 * Scenario: a transfer that needs more memory than the limit.
	 *
	 * Given a published list from an earlier update, and an rsync double that
	 *   needs one 320 MiB allocation before it writes its body
	 * When pfb_download() fetches the feed with format 'rsync'
	 * Then the allocation fails, the fetch fails as an rsync failure with the
	 *   double's exit status, nothing new is published, and the earlier list stays.
	 */
	public function test_a_transfer_that_needs_more_memory_than_the_limit_fails_and_the_feed_keeps_its_list(): void
	{
		$prior = "{$this->workdir}/feed.orig";
		file_put_contents($prior, 'prior-good');

		$result = $this->fetch('RsyncGrow', 'grow');

		$this->assertFileExists("{$this->workdir}/double.started",
			"the site must spawn the injected rsync double through the \$pfb['rsync_bin'] seam");
		$this->assertFalse($result->success,
			'a transfer that needs more memory than the limit must fail; dd said: ' . $this->readMark('dd'));
		$this->assertStringContainsString('RSYNC Failed (exit 22)', $this->logText(),
			'the refusal must be the ordinary rsync failure, carrying rsync\'s exit status');
		$this->assertFileDoesNotExist("{$this->workdir}/feed.raw",
			'the failed transfer must not leave a body behind');
		$this->assertSame('prior-good', (string) file_get_contents($prior),
			'the feed must keep the list it published before');
	}

	/**
	 * A shell that cannot set the memory limit (a lower hard limit is already in
	 * place) must run no rsync at all, as with ulimit -f: the limit is set, or the
	 * command stops, before timeout(1) starts the transfer.
	 */
	public function test_a_shell_that_cannot_set_the_memory_limit_runs_no_rsync(): void
	{
		$GLOBALS['pfb']['timeout']   = '/bin/timeout-fake';
		$GLOBALS['pfb']['rsync_bin'] = '/bin/rsync-fake';

		$cmd = pfb_rsync_transfer_cmd('host::module/list', '/tmp/feed.raw', 8192, 300);

		$this->assertStringStartsWith(
			'ulimit -f 8192 || exit 1; ulimit -v ' . self::ADDRESS_SPACE_KIB . ' || exit 1; '
			. escapeshellarg('/bin/timeout-fake') . ' ',
			$cmd,
			'the memory limit must be set fail-closed ahead of the transfer: ' . $cmd);
	}
}
