<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/HttpFixtureReadiness.php';

/**
 * A Blacklist download named like a folder the package keeps in its database folder ('deny'
 * here) is refused by the Blacklist arm itself: the download is removed and the folder is left
 * as it was. Runs pfb_download() against a loopback HTTP fixture serving a real category archive,
 * once gzip-compressed and once as a plain tar, which take the two Blacklist arms.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_blacklist_category_name')]
final class BlacklistReservedNameArmTest extends TestCase
{
	private const SERVED = "198.51.100.7\n";

	private string $dir;

	/** @var resource|null */
	private $server = NULL;

	/** @var array<string,mixed> */
	private array $saved_pfb = [];

	/** @var array<string,bool> */
	private array $saved_pfb_exists = [];

	/** @var array<string,mixed> */
	private array $saved_config = [];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_bl_reserved_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		foreach (['log', 'errlog', 'pnow', 'dbdir', 'mime_types'] as $key) {
			$this->saved_pfb_exists[$key] = array_key_exists($key, $GLOBALS['pfb'] ?? []);
			$this->saved_pfb[$key] = $GLOBALS['pfb'][$key] ?? NULL;
		}
		$this->saved_config = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['pnow'] = 'now';
		$GLOBALS['pfb']['dbdir'] = "{$this->dir}/db";
		$GLOBALS['pfb']['mime_types'] = $GLOBALS['pfb_shipped_mime_types'] ?? $GLOBALS['pfb']['mime_types'] ?? [];
		$this->assertTrue(mkdir("{$this->dir}/db/deny", 0700, TRUE));
		$this->assertNotFalse(file_put_contents("{$this->dir}/db/deny/pfB_feed.txt", self::SERVED));
	}

	protected function tearDown(): void
	{
		if (is_resource($this->server)) {
			proc_terminate($this->server);
			proc_close($this->server);
			$this->server = NULL;
		}
		foreach ($this->saved_pfb as $key => $value) {
			if ($this->saved_pfb_exists[$key]) {
				$GLOBALS['pfb'][$key] = $value;
			} else {
				unset($GLOBALS['pfb'][$key]);
			}
		}
		$GLOBALS['config'] = $this->saved_config;
		$it = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS),
			RecursiveIteratorIterator::CHILD_FIRST
		);
		foreach ($it as $file) {
			$file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
		}
		rmdir($this->dir);
	}

	/** A category archive the way a Blacklist provider ships it, gzip-compressed or a plain tar. */
	private function categoryArchive(bool $gzip): string
	{
		$src = "{$this->dir}/src";
		$this->assertTrue(mkdir("{$src}/blacklists/adult", 0700, TRUE));
		$this->assertNotFalse(file_put_contents("{$src}/blacklists/adult/domains", "adult.example\n"));
		$path = "{$this->dir}/served.tar" . ($gzip ? '.gz' : '');
		exec(escapeshellarg(pfb_test_tar()) . ($gzip ? ' -czf ' : ' -cf ') . escapeshellarg($path) . ' -C ' . escapeshellarg($src)
			. ' blacklists/adult/domains', $out, $rc);
		$this->assertSame(0, $rc, 'the archive tool could not build the fixture');
		return $path;
	}

	/** Serve $source as $type on a loopback port; returns the port. */
	private function serve(string $source, string $type): int
	{
		$router = "{$this->dir}/router.php";
		$routerSrc = <<<'PHP'
<?php
$uri = $_SERVER['REQUEST_URI'] ?? '';
if ($uri === '/__pfb_ready' || str_starts_with($uri, '/__pfb_ready/')) {
	if ($uri === '/__pfb_ready') {
		echo getenv('READY_TOKEN');
	}
	return;
}
header('Content-Type: ' . %s);
readfile(%s);
PHP;
		$this->assertNotFalse(file_put_contents($router, sprintf($routerSrc, var_export($type, TRUE), var_export($source, TRUE))));
		$failures = [];
		for ($try = 0; $try < 10; $try++) {
			$nonce = bin2hex(random_bytes(16));
			$stderr = "{$this->dir}/server-{$try}.stderr";
			$proc = proc_open(
				['php', '-S', '127.0.0.1:0', $router],
				[1 => ['file', '/dev/null', 'w'], 2 => ['file', $stderr, 'w']],
				$pipes,
				$this->dir,
				['READY_TOKEN' => $nonce, 'PATH' => (string) getenv('PATH')]
			);
			if (!is_resource($proc)) {
				$failures[] = 'proc_open failed';
				continue;
			}
			$candidate = pfb_test_http_fixture_port($stderr);
			for ($poll = 0; $poll < 40; $poll++) {
				if (pfb_test_http_fixture_event_received($candidate, $nonce)) {
					$this->server = $proc;
					return $candidate;
				}
				usleep(50000);
			}
			proc_terminate($proc);
			proc_close($proc);
			$failures[] = "port {$candidate}: " . trim((string) @file_get_contents($stderr));
		}
		$this->fail('loopback HTTP fixture unavailable; ' . implode(' | ', $failures));
	}

	/** @return array<string, array{0: bool, 1: string, 2: string}> */
	public static function arms(): array
	{
		return [
			'gzip arm'      => [TRUE, 'application/gzip', 'deny.tar.gz'],
			'plain tar arm' => [FALSE, 'application/x-tar', 'deny.tar'],
		];
	}

	#[DataProvider('arms')]
	public function testAReservedDownloadNameIsRefusedByTheArmAndTheFolderIsKept(bool $gzip, string $type, string $name): void
	{
		$port = $this->serve($this->categoryArchive($gzip), $type);
		$db = "{$this->dir}/db";

		$result = pfb_download(new PfbDownloadRequest(
			listUrl: "http://127.0.0.1:{$port}/blacklists",
			downloadPath: "{$db}/{$name}",
			flex: FALSE,
			header: "{$db}/{$name}",
			format: '',
			logType: 1,
			timeout: 30,
			type: 'blacklist',
		));

		$this->assertFalse($result->success, 'a reserved name fails the Blacklist download');
		$this->assertStringContainsString("Invalid filename [{$name}]", (string) @file_get_contents($GLOBALS['pfb']['log']), 'the arm refused the name');
		$this->assertSame(['pfB_feed.txt'], array_values(array_diff(scandir("{$db}/deny") ?: [], ['.', '..'])), 'the folder keeps its files and gains none');
		$this->assertSame(self::SERVED, file_get_contents("{$db}/deny/pfB_feed.txt"));
		$this->assertSame([], glob("{$db}/{$name}*") ?: [], 'the download is removed');
	}
}
