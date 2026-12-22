<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #5384: an uncompressed ET IQRisk download keeps a gzip of the full body
 * for a later reload, and a failed reload drops that reprocessed list before the parse.
 */
final class EtReloadKeepsListsTest extends TestCase
{
	private const BODY = "192.0.2.10,1,90\n192.0.2.20,2,40\n";

	private static string $source;

	/** @var array<int,resource> */
	private array $servers = [];

	private string $workdir = '';

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $savedPfb = [];

	private string $savedSocketTimeout = '';

	/** @var array<string,mixed> */
	private array $savedGlobals = [];

	/** @var array<string,bool> */
	private array $hadGlobal = [];

	public static function setUpBeforeClass(): void
	{
		self::$source = php_strip_whitespace(
			dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc'
		);
		if (self::$source === '') {
			throw new RuntimeException('test bootstrap: failed to read comment-free pfblockerng_apply.inc');
		}
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc';
	}

	protected function setUp(): void
	{
		$this->savedSocketTimeout = (string) ini_get('default_socket_timeout');
		foreach (array('config', 'pfb_test_resolve_map', 'pfb_test_configured_ips') as $name) {
			$this->hadGlobal[$name] = array_key_exists($name, $GLOBALS);
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_resolve_map'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		$workdir = tempnam(sys_get_temp_dir(), 'pfbll');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;
		foreach (array('log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'dbdir', 'local_max_bytes', 'script', 'etblock', 'etmatch') as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']    = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']   = 'now';
		$GLOBALS['pfb']['dbdir']  = $workdir;
		$GLOBALS['pfb']['local_max_bytes'] = 64;
	}

	protected function tearDown(): void
	{
		ini_set('default_socket_timeout', $this->savedSocketTimeout);
		foreach ($this->servers as $server) {
			if (is_resource($server)) {
				proc_terminate($server);
				proc_close($server);
			}
		}
		$this->servers = [];
		foreach ($this->savedPfb as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		$this->savedPfb = [];
		foreach ($this->hadGlobal as $name => $had) {
			if ($had) {
				$GLOBALS[$name] = $this->savedGlobals[$name];
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->hadGlobal = [];
		$this->savedGlobals = [];
		@rmdir("{$this->workdir}/feed.txt.raw");
		foreach ((array) glob("{$this->workdir}/*") as $f) {
			@unlink((string) $f);
		}
		@rmdir($this->workdir);
	}

	/**
	 * Answers one request with $response verbatim, then holds the connection open
	 * for $holdSeconds (hard cap, the process is also reaped in tearDown) before closing.
	 */
	private function startRawServer(string $response, int $holdSeconds = 0, int $dripMicros = 0, int $headerDelayMicros = 0, int $headerDripMicros = 0): int
	{
		$script = "{$this->workdir}/raw.php";
		$this->assertNotFalse(file_put_contents($script, <<<'PHP'
<?php
[, $portFile, $responseFile, $hold, $drip, $hdelay, $hdrip] = $argv;
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
if ($server === FALSE) {
	exit(1);
}
$name = (string) stream_socket_get_name($server, FALSE);
file_put_contents("{$portFile}.tmp", substr($name, strrpos($name, ':') + 1));
rename("{$portFile}.tmp", $portFile);
while (($conn = @stream_socket_accept($server, 30)) !== FALSE) {
	while (($line = fgets($conn)) !== FALSE && rtrim($line, "\r\n") !== '') {
	}
	usleep((int) $hdelay);
	file_put_contents("{$portFile}.replied", '1');
	$resp = (string) file_get_contents($responseFile);
	if ((int) $hdrip > 0) {
		// Header lines one per $hdrip microseconds, then the body at once.
		$cut = strpos($resp, "\r\n\r\n") + 4;
		foreach (explode("\r\n", substr($resp, 0, $cut - 4)) as $hline) {
			usleep((int) $hdrip);
			@fwrite($conn, "{$hline}\r\n");
		}
		$resp = "\r\n" . substr($resp, $cut);
	}
	if ((int) $drip > 0) {
		// Headers at once, then the body one byte per $drip microseconds.
		$cut = strpos($resp, "\r\n\r\n") + 4;
		fwrite($conn, substr($resp, 0, $cut));
		foreach (str_split(substr($resp, $cut)) as $byte) {
			usleep((int) $drip);
			if (@fwrite($conn, $byte) === FALSE) {
				break;
			}
		}
	} else {
		fwrite($conn, $resp);
	}
	sleep((int) $hold);
	// Marker first: a fetch that waited for EOF must not be able to return before it exists.
	file_put_contents("{$portFile}.closed", '1');
	fclose($conn);
}
PHP));
		$this->assertNotFalse(file_put_contents("{$this->workdir}/response.bin", $response));
		$portFile = "{$this->workdir}/port";
		$proc = proc_open(
			['php', $script, $portFile, "{$this->workdir}/response.bin", (string) $holdSeconds, (string) $dripMicros, (string) $headerDelayMicros, (string) $headerDripMicros],
			[1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
			$pipes
		);
		$this->assertIsResource($proc);
		$this->servers[] = $proc;
		for ($i = 0; $i < 100 && !is_file($portFile); $i++) {
			usleep(50000);
		}
		$port = (int) @file_get_contents($portFile);
		$this->assertGreaterThan(0, $port, 'raw fixture server did not start');
		return $port;
	}

	private function serve(string $status, string $body, bool $withLength = TRUE, int $declared = -1, int $holdSeconds = 0, int $dripMicros = 0, int $headerDelayMicros = 0): int
	{
		$len = $withLength ? 'Content-Length: ' . ($declared >= 0 ? $declared : strlen($body)) . "\r\n" : '';
		return $this->startRawServer("HTTP/1.1 {$status}\r\n{$len}Connection: close\r\n\r\n{$body}", $holdSeconds, $dripMicros, $headerDelayMicros);
	}

	/** Point the ET step at a stub in this test's temp dir. Exit 0 completes; exit 1 refuses. */
	private function installEtStub(int $exit): void
	{
		$path = "{$this->workdir}/et-stub.sh";
		$record = "{$this->workdir}/et-args.txt";
		$script = "#!/bin/sh\nprintf '%s\\n' \"\$*\" > " . escapeshellarg($record) . "\nexit {$exit}\n";
		$this->assertNotFalse(file_put_contents($path, $script));
		$this->assertTrue(chmod($path, 0755));
		$GLOBALS['pfb']['script'] = $path;
		$GLOBALS['pfb']['etblock'] = 'ET_Cnc';
		$GLOBALS['pfb']['etmatch'] = 'x';
	}

	private function download(string $urlPath, string $body): PfbDownloadResult
	{
		$port = $this->serve('200 OK', $body);
		return pfb_download(new PfbDownloadRequest(
			listUrl: "http://127.0.0.1:{$port}{$urlPath}",
			downloadPath: "{$this->workdir}/EtFeed",
			flex: FALSE,
			header: 'EtFeed',
			format: '',
			logType: 1,
			timeout: 30,
		));
	}

	private function logText(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/** An uncompressed IQRisk download keeps a gzip of the full body. */
	public function testUncompressedIqRiskDownloadKeepsAGzipOfTheFullBody(): void
	{
		$this->installEtStub(0);
		$result = $this->download('/iprepdata.txt', self::BODY);
		$raw = "{$this->workdir}/EtFeed.raw";

		$this->assertTrue($result->success, $this->logText());
		$this->assertFileExists($raw, 'an uncompressed IQRisk download must keep a .raw copy of the full download');
		$this->assertSame(self::BODY, gzdecode((string) file_get_contents($raw)), 'the kept .raw must be a gzip of the downloaded body');
	}

	/** Feeding that kept download back through the reuse pipeline publishes the full body again. */
	public function testKeptRawPublishesTheFullDownloadAgain(): void
	{
		$this->installEtStub(0);
		$result = $this->download('/iprepdata.txt', self::BODY);
		$orig = "{$this->workdir}/EtFeed.orig";
		$raw = "{$this->workdir}/EtFeed.raw";

		$this->assertTrue($result->success, $this->logText());
		$this->assertNotFalse(file_put_contents($orig, "stale published list\n"));
		$published = pfb_apply_gunzip_orig_pipeline($raw, $orig, NULL);

		$this->assertSame(
			self::BODY,
			(string) file_get_contents($orig),
			'feeding the kept download back through the reuse pipeline must publish the full download again'
		);
		$this->assertTrue($published, 'the reuse pipeline must report that it published the download');
	}

	/** A gzip IQRisk download keeps its own gzip .raw unchanged. */
	public function testGzipIqRiskDownloadKeepsItsOwnRawUnchanged(): void
	{
		$this->installEtStub(0);
		$gzip = (string) gzencode(self::BODY);
		$result = $this->download('/iprepdata.txt', $gzip);

		$this->assertTrue($result->success, $this->logText());
		$this->assertSame($gzip, (string) file_get_contents("{$this->workdir}/EtFeed.raw"), 'a gzip IQRisk download must keep the gzip it was served');
	}

	/** When the ET step fails, neither the published list nor the kept download is left behind. */
	public function testFailedEtStepLeavesNeitherOrigNorRaw(): void
	{
		$this->installEtStub(1);
		$result = $this->download('/iprepdata.txt', self::BODY);

		$this->assertFalse($result->success, $this->logText());
		$this->assertStringContainsString('et ', (string) @file_get_contents("{$this->workdir}/et-args.txt"), 'the ET step must have run');
		$this->assertFileDoesNotExist("{$this->workdir}/EtFeed.orig", 'a failed ET step must not leave .orig behind');
		$this->assertFileDoesNotExist("{$this->workdir}/EtFeed.raw", 'a failed ET step must not leave .raw behind');
	}

	/** A plain feed that is not an ET list still leaves no .raw behind. */
	public function testPlainFeedDownloadLeavesNoRaw(): void
	{
		$this->installEtStub(0);
		$result = $this->download('/plain.txt', self::BODY);

		$this->assertTrue($result->success, $this->logText());
		$this->assertFileDoesNotExist("{$this->workdir}/EtFeed.raw", 'a plain feed must not keep a .raw copy');
		$this->assertSame(self::BODY, (string) file_get_contents("{$this->workdir}/EtFeed.orig"), 'a plain feed is published as the downloaded body');
	}

	/**
	 * Comment-free scope of the reuse ET dispatch: from the iprepdata gate
	 * to the download arm that follows the reuse branch.
	 */
	private function reuseEtScope(): string
	{
		$et = strpos(self::$source, 'strpos($row[\'url\'], \'iprepdata.txt\') !== FALSE');
		$this->assertNotFalse($et, 'reuse ET dispatch anchor missing');
		$download = strpos(self::$source, 'pfb_download(new PfbDownloadRequest(', $et);
		$this->assertNotFalse($download, 'reuse scope end anchor missing');
		return substr(self::$source, $et, $download - $et);
	}

	/** A failed reload drops the reprocessed list and leaves the feed before the parse. */
	public function testFailedReuseDropsTheReprocessedListBeforeTheParse(): void
	{
		$scope = $this->reuseEtScope();
		$gate = strpos($scope, 'if (!pfb_download_extraction_succeeded($et_status)) {');
		$this->assertNotFalse($gate, 'the reuse pass must gate on processet failing');
		$after = strpos($scope, 'if ($pfb_unstaged && $pfb_reuse_ok)', $gate);
		$this->assertNotFalse($after, 'the reuse failure branch must end before the rest of the pass');
		$this->assertGreaterThan($gate, $after);
		$block = substr($scope, $gate, $after - $gate);

		$missing = array();
		if (preg_match('/unlink(?:_if_exists)?\(\s*"\{\$file_dwn\}\.orig/', $block) !== 1) {
			$missing[] = 'unlink of {$file_dwn}.orig';
		}
		if (preg_match('/unlink(?:_if_exists)?\(\s*"\{\$file_dwn\}\.orig"/', $block) !== 1
			&& !str_contains($block, "''") && !str_contains($block, '""')) {
			$missing[] = 'the .orig file itself';
		}
		foreach (array('.xxhash128', '.md5', '.etag', '.lastmod') as $suffix) {
			if (!str_contains($block, $suffix)) {
				$missing[] = $suffix;
			}
		}
		if (preg_match('/unlink(?:_if_exists)?\(\s*"\{\$file_dwn\}\.raw"/', $block) !== 1) {
			$missing[] = 'unlink of {$file_dwn}.raw';
		}
		if (!str_contains($block, 'continue;')) {
			$missing[] = 'continue;';
		}
		$this->assertSame(
			array(),
			$missing,
			'a failed reload must drop the reprocessed list and its sidecars, drop the kept download, and leave the feed before the parse'
		);
	}
}
