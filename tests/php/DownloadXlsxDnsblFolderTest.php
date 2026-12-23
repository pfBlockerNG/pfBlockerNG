<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #5424: a zipped workbook downloaded into the DNSBL folder is handed to
 * the helper as `xlsx <header> dnsbl`. A workbook downloaded into any other
 * folder stays `xlsx <header>`.
 */
#[CoversFunction('pfb_download')]
final class DownloadXlsxDnsblFolderTest extends TestCase
{
	private const HEADER = 'XlsxFeed';

	/** @var array<int, resource> */
	private array $servers = [];

	private string $workdir = '';

	private string $record = '';

	/** @var array<string, mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $savedPfb = [];

	private string $savedSocketTimeout = '';

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	/** @var array<string, bool> */
	private array $hadGlobal = [];

	protected function setUp(): void
	{
		$this->savedSocketTimeout = (string) ini_get('default_socket_timeout');
		foreach (['config', 'pfb_test_resolve_map', 'pfb_test_configured_ips'] as $name) {
			$this->hadGlobal[$name] = array_key_exists($name, $GLOBALS);
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_resolve_map'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		$workdir = tempnam(sys_get_temp_dir(), 'pfbxlsx');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;
		$this->record = "{$workdir}/script-args.txt";
		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'dbdir', 'script', 'dnsorigdir', 'origdir'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']        = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']     = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']       = 'now';
		$GLOBALS['pfb']['dbdir']      = $workdir;
		$GLOBALS['pfb']['dnsorigdir'] = "{$workdir}/dnsblorig";
		$GLOBALS['pfb']['origdir']    = "{$workdir}/original";
		$this->assertTrue(mkdir($GLOBALS['pfb']['dnsorigdir'], 0700));
		$this->assertTrue(mkdir($GLOBALS['pfb']['origdir'], 0700));
		$this->installHelper();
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
		foreach (['dnsblorig', 'original'] as $sub) {
			foreach ((array) glob("{$this->workdir}/{$sub}/*") as $f) {
				@unlink((string) $f);
			}
			@rmdir("{$this->workdir}/{$sub}");
		}
		foreach ((array) glob("{$this->workdir}/*") as $f) {
			@unlink((string) $f);
		}
		@rmdir($this->workdir);
	}

	/** A download whose file lands in the DNSBL folder passes dnsbl to the helper. */
	public function testAWorkbookDownloadedIntoTheDnsblFolderIsUnpackedAsDnsbl(): void
	{
		$this->assertHelperSaw($GLOBALS['pfb']['dnsorigdir'], ['xlsx', self::HEADER, 'dnsbl']);
	}

	/** A download whose file lands in the IP folder passes no dnsbl word. */
	public function testAWorkbookDownloadedIntoTheIpFolderIsUnpackedWithoutDnsbl(): void
	{
		$this->assertHelperSaw($GLOBALS['pfb']['origdir'], ['xlsx', self::HEADER]);
	}

	/** @param list<string> $expected */
	private function assertHelperSaw(string $folder, array $expected): void
	{
		@unlink($this->record);
		$port = $this->serve($this->workbookZip());
		$result = pfb_download(new PfbDownloadRequest(
			listUrl: "http://127.0.0.1:{$port}/book.xlsx",
			downloadPath: "{$folder}/" . self::HEADER,
			flex: FALSE,
			header: self::HEADER,
			format: '',
			logType: 1,
			timeout: 30,
		));
		$seen = is_file($this->record) ? file($this->record, FILE_IGNORE_NEW_LINES) : NULL;
		$this->assertSame(
			$expected,
			$seen,
			'helper arguments for a workbook in ' . basename($folder)
			. '; download reported ' . ($result->success ? 'success' : 'failure')
			. '; log=' . $this->logText()
		);
	}

	/** One zip member whose name holds .xlsx, so the download takes the workbook arm. */
	private function workbookZip(): string
	{
		$path = "{$this->workdir}/container.zip";
		if (class_exists(ZipArchive::class)) {
			$zip = new ZipArchive();
			$this->assertSame(TRUE, $zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE));
			$this->assertSame(TRUE, $zip->addFromString('book.xlsx', 'workbook'));
			$this->assertSame(TRUE, $zip->close());
		} else {
			$member = "{$this->workdir}/book.xlsx";
			$this->assertNotFalse(file_put_contents($member, 'workbook'));
			$tar = (string) ($GLOBALS['pfb']['tar'] ?? 'bsdtar');
			exec(
				escapeshellarg($tar) . ' --format zip -cf ' . escapeshellarg($path)
				. ' -C ' . escapeshellarg($this->workdir) . ' book.xlsx',
				$out,
				$rc
			);
			$this->assertSame(0, $rc, implode("\n", $out));
			@unlink($member);
		}
		$body = file_get_contents($path);
		$this->assertNotFalse($body);
		$this->assertNotSame('', $body);
		return $body;
	}

	/** The stand-in records each argument, then refuses, so only the command line is under test. */
	private function installHelper(): void
	{
		$path = "{$this->workdir}/pfb-script.sh";
		$script = "#!/bin/sh\nprintf '%s\\n' \"\$@\" > " . escapeshellarg($this->record) . "\nexit 1\n";
		$this->assertNotFalse(file_put_contents($path, $script));
		$this->assertTrue(chmod($path, 0755));
		$GLOBALS['pfb']['script'] = $path;
	}

	private function serve(string $body): int
	{
		$script = "{$this->workdir}/raw.php";
		$this->assertNotFalse(file_put_contents($script, <<<'PHP'
<?php
[, $portFile, $responseFile] = $argv;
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
	fwrite($conn, (string) file_get_contents($responseFile));
	fclose($conn);
}
PHP));
		$response = "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($body) . "\r\nConnection: close\r\n\r\n{$body}";
		$this->assertNotFalse(file_put_contents("{$this->workdir}/response.bin", $response));
		$portFile = "{$this->workdir}/port";
		@unlink($portFile);
		$proc = proc_open(
			['php', $script, $portFile, "{$this->workdir}/response.bin"],
			[1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
			$pipes
		);
		$this->assertIsResource($proc);
		$this->servers[] = $proc;
		for ($i = 0; $i < 100 && !is_file($portFile); $i++) {
			usleep(50000);
		}
		$port = (int) @file_get_contents($portFile);
		$this->assertGreaterThan(0, $port, 'local fixture server did not start');
		return $port;
	}

	private function logText(): string
	{
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$err = (string) @file_get_contents($GLOBALS['pfb']['errlog']);
		return $log . $err;
	}
}
