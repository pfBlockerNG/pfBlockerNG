<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/HttpFixtureReadiness.php';

/**
 * GeoIP ZIP downloads publish every safe archive member to the directory
 * target and never create TOP1M detector artifacts.
 */
#[CoversFunction('pfb_download')]
final class GeoipZipPublicationTest extends TestCase
{
	private string $dir;

	/** @var resource|null */
	private $server = NULL;

	/** @var array<string,mixed> */
	private array $saved_pfb = [];
	/** @var array<string,bool> */
	private array $saved_pfb_exists = [];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_geoip_zip_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->dir, 0777, TRUE));
		foreach (['log', 'errlog', 'pnow', 'dbdir'] as $key) {
			$this->saved_pfb_exists[$key] = array_key_exists($key, $GLOBALS['pfb'] ?? []);
			$this->saved_pfb[$key] = $GLOBALS['pfb'][$key] ?? NULL;
		}
		$this->saved_pfb_exists['mime_types'] = array_key_exists('mime_types', $GLOBALS['pfb'] ?? []);
		$this->saved_pfb['mime_types'] = $GLOBALS['pfb']['mime_types'] ?? NULL;
		$GLOBALS['pfb']['mime_types'] = $GLOBALS['pfb_shipped_mime_types'] ?? $GLOBALS['pfb']['mime_types'] ?? [];
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['pnow'] = 'now';
		$GLOBALS['pfb']['dbdir'] = "{$this->dir}/db";
		$this->assertTrue(mkdir($GLOBALS['pfb']['dbdir']));
	}

	protected function tearDown(): void
	{
		if (is_resource($this->server)) {
			proc_terminate($this->server);
			proc_close($this->server);
		}
		foreach ($this->saved_pfb as $key => $value) {
			if (!$this->saved_pfb_exists[$key]) {
				unset($GLOBALS['pfb'][$key]);
			} else {
				$GLOBALS['pfb'][$key] = $value;
			}
		}
		if (is_dir($this->dir)) {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS),
				RecursiveIteratorIterator::CHILD_FIRST
			);
			foreach ($it as $file) {
				$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
			}
			rmdir($this->dir);
		}
	}

	public function testGeoipZipDirectoryPublishesAllMembersWithoutTop1mArtifacts(): void
	{
		$archive = $this->zipFixture([
			'GeoLite2-Country-CSV_20260801/GeoLite2-Country-Blocks-IPv4.csv' => "one\n",
			'GeoLite2-Country-CSV_20260801/GeoLite2-Country-Locations-en.csv' => "two\n",
		]);
		exec(escapeshellarg(pfb_test_tar()) . ' -tf ' . escapeshellarg($archive) . ' >/dev/null 2>&1', $output, $status);
		if ($status !== 0) {
			$this->markTestSkipped('the archiver cannot read ZIP on this host; pfSense uses bsdtar');
		}
		$base = "{$this->dir}/geoip-feed";
		$target = "{$this->dir}/geoip-share";
		$this->assertTrue(mkdir($target));
		file_put_contents("{$target}/old.dat", "old\n");

		$result = $this->downloadGeoip($archive, $base, $target);
		$this->assertTrue($result->success);
		$this->assertSame("one\n", file_get_contents("{$target}/GeoLite2-Country-Blocks-IPv4.csv"));
		$this->assertSame("two\n", file_get_contents("{$target}/GeoLite2-Country-Locations-en.csv"));
		$this->assertSame("old\n", file_get_contents("{$target}/old.dat"));
		$this->assertFileDoesNotExist("{$base}.raw");
		$this->assertFileDoesNotExist("{$base}.orig");
		$this->assertFileDoesNotExist("{$base}.xxhash128");
		$this->assertFileDoesNotExist("{$base}.md5");
		$this->assertFileDoesNotExist("{$base}.source");
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dbdir'] . '/top-1m.update');
		$this->assertSame([], glob("{$this->dir}/.pfbtop1m_*") ?: []);
	}

	/**
	 * Scenario: the CSV archive as MaxMind documents it.
	 *   Given  a zip holding every member of the GeoLite2 Country CSV layout
	 *   When   the GeoIP zip arm publishes it
	 *   Then   every member reaches the share, so no real archive is refused.
	 */
	public function testEveryMemberOfTheGeoLite2CountryCsvLayoutIsPublished(): void
	{
		$names = ['COPYRIGHT.txt', 'LICENSE.txt', 'GeoLite2-Country-Blocks-IPv4.csv', 'GeoLite2-Country-Blocks-IPv6.csv'];
		foreach (['de', 'en', 'es', 'fr', 'ja', 'pt-BR', 'ru', 'zh-CN'] as $locale) {
			$names[] = "GeoLite2-Country-Locations-{$locale}.csv";
		}
		$members = [];
		foreach ($names as $name) {
			$members["GeoLite2-Country-CSV_20260801/{$name}"] = "{$name}\n";
		}
		$archive = $this->zipArchiveOrSkip($members);
		$target = "{$this->dir}/geoip-share";
		$this->assertTrue(mkdir($target));

		$result = $this->downloadGeoip($archive, "{$this->dir}/geoip-feed", $target);

		$this->assertTrue($result->success, 'a real-shaped CSV archive must publish');
		foreach ($names as $name) {
			$this->assertSame("{$name}\n", @file_get_contents("{$target}/{$name}"), "{$name} must be published");
		}
	}

	/** @return array<string,array{0:string}> */
	public static function foreignMemberNames(): array
	{
		return [
			'the IPinfo ASN table' => ['asn.csv'],
			'the change-check body of another download' => ['asn.csv.gz.md5.raw'],
			'the scratch file of another download' => ['asn.csv.gz.raw'],
			'a file MaxMind does not ship' => ['GeoLite2-Country-Locations-xx.csv'],
		];
	}

	/**
	 * Scenario: the CSV archive carries a plain file under a foreign name.
	 *   Given  a share holding the IPinfo ASN table
	 *   And    a zip holding a MaxMind CSV file plus a member under that name
	 *   When   the GeoIP zip arm publishes it
	 *   Then   the download fails, the ASN table is untouched and nothing new appears.
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('foreignMemberNames')]
	public function testAGeoipZipMemberUnderAForeignNameRefusesThePublication(string $name): void
	{
		$archive = $this->zipArchiveOrSkip([
			'GeoLite2-Country-CSV_20260801/GeoLite2-Country-Locations-en.csv' => "fresh\n",
			"GeoLite2-Country-CSV_20260801/{$name}" => "unexpected\n",
		]);
		$target = "{$this->dir}/geoip-share";
		$this->assertTrue(mkdir($target));
		$this->assertNotFalse(file_put_contents("{$target}/asn.csv", "last-good-asn-table\n"));

		$result = $this->downloadGeoip($archive, "{$this->dir}/geoip-feed", $target);

		$this->assertFalse($result->success, "a member named {$name} must refuse the publication");
		$this->assertSame("last-good-asn-table\n", file_get_contents("{$target}/asn.csv"));
		$this->assertSame(['asn.csv'], array_values(array_diff(scandir($target), ['.', '..'])),
			'a refused publication must add nothing to the share');
	}

	/** @param array<string,string> $entries */
	private function zipArchiveOrSkip(array $entries): string
	{
		$archive = $this->zipFixture($entries);
		exec(escapeshellarg(pfb_test_tar()) . ' -tf ' . escapeshellarg($archive) . ' >/dev/null 2>&1', $output, $status);
		if ($status !== 0) {
			$this->markTestSkipped('the archiver cannot read ZIP on this host; pfSense uses bsdtar');
		}
		return $archive;
	}

	/** @param array<string,string> $entries */
	private function zipFixture(array $entries): string
	{
		$path = "{$this->dir}/geoip.zip";
		$zip = new ZipArchive();
		$this->assertSame(TRUE, $zip->open($path, ZipArchive::CREATE));
		foreach ($entries as $member => $body) {
			$this->assertTrue($zip->addFromString($member, $body));
		}
		$this->assertTrue($zip->close());
		return $path;
	}

	private function downloadGeoip(string $source, string $base, string $target): PfbDownloadResult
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
readfile(%s);
PHP;
		$this->assertNotFalse(file_put_contents($router, sprintf($routerSrc, var_export($source, TRUE))));
		$failures = [];
		$port = 0;
		for ($try = 0; $try < 10 && $port === 0; $try++) {
			$nonce = bin2hex(random_bytes(16));
			$stderr = "{$this->dir}/server-{$try}-{$nonce}.stderr";
			$proc = proc_open(
				['php', '-S', '127.0.0.1:0', $router],
				[1 => ['file', '/dev/null', 'w'], 2 => ['file', $stderr, 'w']],
				$pipes,
				$this->dir,
				[
					'READY_TOKEN' => $nonce,
					'PATH' => (string) getenv('PATH'),
				]
			);
			if (!is_resource($proc)) {
				$failures[] = 'port 0: process=proc_open failed stderr=(unavailable)';
				continue;
			}
			$candidate = pfb_test_http_fixture_port($stderr);
			for ($poll = 0; $poll < 40; $poll++) {
				if (pfb_test_http_fixture_event_received($candidate, $nonce)) {
					$this->server = $proc;
					$port = $candidate;
					break;
				}
				usleep(50000);
			}
			if ($port === 0) {
				$status = proc_get_status($proc);
				if ($status['running']) {
					proc_terminate($proc);
				}
				$closeExit = proc_close($proc);
				$stderrText = trim((string) @file_get_contents($stderr));
				$failures[] = sprintf(
					'port %d: process[running=%s exit=%d close=%d] stderr=%s',
					$candidate,
					$status['running'] ? 'true' : 'false',
					$status['exitcode'],
					$closeExit,
					$stderrText === '' ? '(empty)' : $stderrText
				);
			}
		}
		if ($port === 0) {
			$this->markTestSkipped(
				'loopback HTTP fixture unavailable; ' . implode(' | ', $failures)
			);
		}
		return pfb_download(new PfbDownloadRequest(
			"http://127.0.0.1:{$port}/feed",
			$base,
			FALSE,
			$target,
			'',
			1,
			'',
			30,
			'geoip'
		));
	}
}
