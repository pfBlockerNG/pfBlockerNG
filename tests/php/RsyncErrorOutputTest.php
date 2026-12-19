<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * rsync names the module and path on its errors ('change_dir "KEY" (in mod) failed',
 * "Unknown module 'KEY'"), in its own spelling of the URL. Its error output is captured with
 * the transfer, never left on the caller's stderr (which a scheduled run appends to its log
 * unfiltered). It is logged only when the logged URL hides nothing; when any part of the URL is
 * hidden (a path segment, a query, a password), the log says only that rsync failed and its
 * exit code.
 *
 * Drives the REAL pfb_download() rsync branch against an rsync double injected through
 * $pfb['rsync_bin']; the double writes its error to stderr and exits 23.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_rsync_transfer_cmd')]
final class RsyncErrorOutputTest extends TestCase
{
	private const KEY = 'K3Y0FTHESUBSCR1BER';

	private string $workdir = '';

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var array<string,mixed> saved fixture globals (absent key = was unset) */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$workdir = tempnam(sys_get_temp_dir(), 'pfbrse');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (['config', 'pfb_test_resolve_map', 'pfb_test_configured_ips'] as $g) {
			if (array_key_exists($g, $GLOBALS)) {
				$this->savedGlobals[$g] = $GLOBALS[$g];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		$GLOBALS['pfb_test_resolve_map'] = ['feed.example.' => [['type' => 'A', 'data' => '203.0.113.80']]];
		// The double connects nowhere, so the address guard is off (as RsyncWallDeadlineTest does).
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'timeout', 'rsync_bin'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']       = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']    = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']      = 'now';
		$GLOBALS['pfb']['timeout']   = $GLOBALS['pfb_test_timeout'];
		$GLOBALS['pfb']['rsync_bin'] = "{$workdir}/rsync-double.sh";
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach (['config', 'pfb_test_resolve_map', 'pfb_test_configured_ips'] as $g) {
			if (array_key_exists($g, $this->savedGlobals)) {
				$GLOBALS[$g] = $this->savedGlobals[$g];
			} else {
				unset($GLOBALS[$g]);
			}
		}
		exec('rm -rf ' . escapeshellarg($this->workdir));
	}

	private function fetchWithError(string $url, string $stderr): string
	{
		$double = "#!/bin/sh\nprintf '%s\\n' " . escapeshellarg($stderr) . " >&2\nexit 23\n";
		$this->assertNotFalse(file_put_contents("{$this->workdir}/rsync-double.sh", $double));
		$this->assertTrue(chmod("{$this->workdir}/rsync-double.sh", 0700));

		$result = pfb_download(new PfbDownloadRequest(
			listUrl: $url,
			downloadPath: "{$this->workdir}/feed",
			flex: FALSE,
			header: 'RsyncErrFeed',
			format: 'rsync',
			logType: 1,
			timeout: 30,
		));
		$this->assertFalse($result->success);
		return (string) @file_get_contents("{$this->workdir}/pfblockerng.log");
	}

	/**
	 * R1. Given a feed URL that hides nothing, then rsync's error is captured with the transfer
	 * and logged with the failure, not left on the caller's stderr.
	 */
	public function test_R1_rsync_error_output_is_captured_with_the_failure(): void
	{
		$log = $this->fetchWithError('rsync://feed.example/list.txt', "@ERROR: Unknown module 'list.txt'");

		$this->assertStringContainsString("RSYNC Failed (exit 23): @ERROR: Unknown module 'list.txt'", $log);
	}

	/** @return array<string, array{string, string}> */
	public static function hiddenPartProvider(): array
	{
		return [
			'a key in a middle path segment' => [
				'rsync://feed.example/mod/' . self::KEY . '/list.txt',
				'rsync: [sender] change_dir "' . self::KEY . '" (in mod) failed: No such file or directory (2)',
			],
			'a key in the query' => [
				'rsync://feed.example/mod/list.txt?token=' . self::KEY,
				'rsync: [sender] link_stat "/list.txt?token=' . self::KEY . '" (in mod) failed',
			],
			'a password in the userinfo' => [
				'rsync://alice:' . self::KEY . '@feed.example/list.txt',
				'rsync: failed to connect to rsync://alice:' . self::KEY . '@feed.example/list.txt',
			],
			'a key in a shorthand module path' => [
				'feed.example::mod/' . self::KEY . '/list.txt',
				'rsync: [sender] change_dir "' . self::KEY . '" (in mod) failed',
			],
		];
	}

	/**
	 * R2. Given a feed URL whose logged form hides a part of it, then rsync's own text is
	 * withheld: the log names the failure and its exit code only.
	 */
	#[DataProvider('hiddenPartProvider')]
	public function test_R2_rsync_text_is_withheld_when_the_url_hides_a_part(string $url, string $stderr): void
	{
		$log = $this->fetchWithError($url, $stderr);

		$this->assertStringContainsString("RSYNC Failed (exit 23)...", $log, 'the failure and its exit code are logged; log was: ' . $log);
		$this->assertStringNotContainsString('rsync: ', $log, "rsync's own text is withheld");
		$this->assertStringNotContainsString(self::KEY, $log);
	}
}
