<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A local feed path written with two leading slashes (`//var/db/pfblockerng/feed.txt`) names the
 * same file as one slash, and the feed URL check accepts it as a local file. parse_url() reads
 * its first path segment as a host, so the download must keep such a path on the local reader
 * and never look that segment up as a feed host.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_filter')]
final class DownloadLocalPathLeadingSlashesTest extends TestCase
{
	private const BODY = "203.0.113.9\n";

	private string $workdir = '';

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var array<string,mixed> saved fixture globals (absent key = was unset) */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$workdir = tempnam(sys_get_temp_dir(), 'pfbls');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map'] as $g) {
			if (array_key_exists($g, $GLOBALS)) {
				$this->savedGlobals[$g] = $GLOBALS[$g];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_configured_ips'] = ['192.168.1.1'];
		$GLOBALS['pfb_test_resolve_map'] = [];

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'dbdir'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']    = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']   = 'now';
		$GLOBALS['pfb']['dbdir']  = $workdir;	// the local-path check accepts only an allowed folder
		$this->assertNotFalse(file_put_contents("{$workdir}/source.txt", self::BODY));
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
		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map'] as $g) {
			if (array_key_exists($g, $this->savedGlobals)) {
				$GLOBALS[$g] = $this->savedGlobals[$g];
			} else {
				unset($GLOBALS[$g]);
			}
		}
		foreach ((array) glob("{$this->workdir}/*") as $f) {
			@unlink((string) $f);
		}
		@rmdir($this->workdir);
	}

	private function fetch(string $path): PfbDownloadResult
	{
		return pfb_download(new PfbDownloadRequest(
			listUrl: $path,
			downloadPath: "{$this->workdir}/feed.txt",
			flex: FALSE,
			header: 'LocalFeed',
			format: '',
			logType: 1,
			type: 'change_detect',
			timeout: 30,
		));
	}

	private function logText(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	public function test_a_local_path_with_two_leading_slashes_is_accepted_as_a_local_file(): void
	{
		$detail = NULL;
		$route  = '';
		$path   = "/{$this->workdir}/source.txt";
		$this->assertStringStartsWith('//', $path);

		$this->assertTrue(pfb_filter($path, PFB_FILTER_URL, 'test', '', FALSE, $detail, $route));
		$this->assertSame('local', $route);
	}

	public function test_a_local_path_with_two_leading_slashes_is_read_from_the_file(): void
	{
		$host = strtok(ltrim($this->workdir, '/'), '/');
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']["{$host}."] = function () use (&$lookups): array {
			$lookups++;
			return ['198.51.100.20'];
		};

		$result = $this->fetch("/{$this->workdir}/source.txt");

		$log = $this->logText();
		$this->assertTrue($result->success, 'log was: ' . $log);
		$this->assertSame(self::BODY, @file_get_contents("{$this->workdir}/feed.txt.raw"), 'log was: ' . $log);
		$this->assertSame(0, $lookups, 'a path segment must not be looked up as a feed host; log was: ' . $log);
	}

	/** Control: the same file with one leading slash is read on the base and after the fix. */
	public function test_control_a_local_path_with_one_leading_slash_is_read_from_the_file(): void
	{
		$result = $this->fetch("{$this->workdir}/source.txt");

		$log = $this->logText();
		$this->assertTrue($result->success, 'log was: ' . $log);
		$this->assertSame(self::BODY, @file_get_contents("{$this->workdir}/feed.txt.raw"), 'log was: ' . $log);
	}
}
