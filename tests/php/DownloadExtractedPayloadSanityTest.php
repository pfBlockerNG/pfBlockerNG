<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/HttpFixtureReadiness.php';

/**
 * Issue #2660 — the content-sanity verdicts must also cover an archive feed's
 * EXTRACTED payload, not only a body libmagic already calls text.
 *
 * Every branch that publishes a decompressed '.orig' (gzip, bzip2, zip, plain tar)
 * is driven end to end through the real pfb_download() over a loopback body, so the
 * assertions ride the production gate instead of a re-implementation. Three things
 * are pinned per row: the same verdict the text path gives those bytes, the same
 * ADR-48 stage=plaintext reject line, and a '.orig' already in service that stays
 * byte-identical — the verdict is evaluated on the STAGED payload, so a refused
 * refresh never reaches the publication. With the scan off every row behaves exactly
 * as it did before the scan covered this path.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_extracted_text_sanity')]
final class DownloadExtractedPayloadSanityTest extends TestCase
{
	/** An HTML error page carrying no blocklist-shaped line anywhere. */
	private const HTML_ERROR = "<!doctype html>\n<html><body><h1>403 Forbidden</h1>\n"
		. "<p>Access denied by the origin</p></body></html>\n";

	private const NUL_BEARING = "1.2.3.4\n\x00garbage\n";

	private const HEALTHY = "192.0.2.10/32\n198.51.100.20\n";

	/** Bytes already in service: a refused refresh must leave them untouched. */
	private const SERVED = "203.0.113.7/32\n";

	private const HEADER = 'pfB_Arc2660_v4';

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
		$this->dir = sys_get_temp_dir() . '/pfb_extracted_sanity_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->dir, 0777, TRUE));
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
		$this->assertTrue(mkdir($GLOBALS['pfb']['dbdir']));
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

	/**
	 * The cells where the extracted payload is what decides the ingest. gzip and bzip2
	 * hand a NUL-bearing or empty payload to the pre-existing compressed-inner MIME gate
	 * first, and a NUL-bearing zip member to the ZIP inner-content gate; those rows are
	 * pinned separately by preemptedRejectMatrix() so this file records the whole
	 * kind x payload surface, not just the half the new scan owns.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string}>
	 */
	public static function extractedRejectMatrix(): array
	{
		return [
			'gzip payload is an HTML error page'  => ['gz',  'html',  'html_error_page'],
			'bzip2 payload is an HTML error page' => ['bz2', 'html',  'html_error_page'],
			'zip payload is an HTML error page'   => ['zip', 'html',  'html_error_page'],
			'tar payload is an HTML error page'   => ['tar', 'html',  'html_error_page'],
			'tar payload carries a NUL byte'      => ['tar', 'nul',   'nul_bytes'],
			'tar payload is empty'                => ['tar', 'empty', 'below_min_content'],
			'zip payload is empty'                => ['zip', 'empty', 'below_min_content'],
		];
	}

	/** @return array<string, array{0: string}> */
	public static function archiveKinds(): array
	{
		return [
			'gzip'      => ['gz'],
			'bzip2'     => ['bz2'],
			'zip'       => ['zip'],
			'plain tar' => ['tar'],
		];
	}

	/**
	 * Rows an earlier gate already refuses. They stay listed so a change that reorders
	 * the gates — letting the sanity scan claim a rejection that names the MIME instead —
	 * is visible rather than silent.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string}>
	 */
	public static function preemptedRejectMatrix(): array
	{
		return [
			'gzip NUL payload is an inner-MIME reject'  => ['gz',  'nul',   'compressed_mime_not_allowed'],
			'gzip empty payload is an inner-MIME reject' => ['gz',  'empty', 'compressed_mime_not_allowed'],
			'bzip2 NUL payload is an inner-MIME reject' => ['bz2', 'nul',   'compressed_mime_not_allowed'],
			'bzip2 empty payload is an inner-MIME reject' => ['bz2', 'empty', 'compressed_mime_not_allowed'],
			'zip NUL payload is an inner-MIME reject'   => ['zip', 'nul',   'inner_mime_not_allowed'],
		];
	}

	/**
	 * Scenario: an archive feed whose extracted payload is not a list.
	 *   Given the scan on and a healthy '.orig' already in service.
	 *   When the archive's payload is bytes the text path calls $verdict.
	 *   Then the download FAILS with the canonical stage=plaintext line naming that
	 *        same verdict, and the served '.orig' is byte-identical.
	 */
	#[DataProvider('extractedRejectMatrix')]
	public function test_extracted_payload_verdict_fails_the_download_and_keeps_the_publication(
		string $kind,
		string $payload_name,
		string $verdict
	): void {
		$payload = self::payload($payload_name);
		$this->assertSame($verdict, pfb_text_sanity($payload),
			'row premise: these bytes must earn exactly this verdict on the text path');

		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, $payload, $base, PfbToggle::On);

		$this->assertFalse($result->success, 'a sanity verdict must fail the download');
		$this->assertStringContainsString(
			'pfb_validate: REJECT feed=' . self::HEADER . " stage=plaintext reason={$verdict}"
			. ' detected=' . basename($base) . '.orig',
			$this->log(),
			'the extracted-payload reject must use the same line shape the text path uses'
		);
		$this->assertSame(self::SERVED, file_get_contents("{$base}.orig"),
			'a refused refresh must leave the previously served payload byte-identical');
		$this->assertFileDoesNotExist("{$base}.raw", 'the refused wire body must not be left behind');
	}

	/**
	 * The scan is a real branch, not a blanket archive refusal: with it on, a healthy
	 * list inside each archive kind still ingests and publishes.
	 */
	#[DataProvider('archiveKinds')]
	public function test_healthy_archive_payload_still_ingests_with_the_scan_on(string $kind): void
	{
		$this->assertNull(pfb_text_sanity(self::HEALTHY),
			'row premise: a healthy list must earn no verdict on the text path');

		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, self::HEALTHY, $base, PfbToggle::On);

		$this->assertTrue($result->success, 'a healthy archive payload must keep ingesting with the scan on');
		$this->assertSame(self::HEALTHY, file_get_contents("{$base}.orig"),
			'the healthy payload must be published');
		$this->assertStringNotContainsString('stage=plaintext', $this->log(),
			'a healthy payload must never draw a sanity reject');
	}

	/**
	 * The registered default is off, and an off install must be unchanged: every row the
	 * scan refuses when on still publishes when off.
	 */
	#[DataProvider('extractedRejectMatrix')]
	public function test_scan_stays_inert_while_the_flag_is_off(
		string $kind,
		string $payload_name,
		string $verdict
	): void {
		$payload = self::payload($payload_name);
		$this->assertSame($verdict, pfb_text_sanity($payload),
			'row premise: the payload still earns a verdict — only the gate is off');

		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, $payload, $base, PfbToggle::Off);

		$this->assertTrue($result->success, 'with the scan off the row must behave as it did before the scan existed');
		$this->assertSame($payload, file_get_contents("{$base}.orig"),
			'the off path must publish the extracted payload unchanged');
		$this->assertStringNotContainsString('stage=plaintext', $this->log(),
			'the scan must never log a verdict while it is off');
	}

	/** An earlier gate keeps its rejection; the sanity scan must not claim it. */
	#[DataProvider('preemptedRejectMatrix')]
	public function test_earlier_gate_keeps_its_own_reason(
		string $kind,
		string $payload_name,
		string $reason
	): void {
		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, self::payload($payload_name), $base, PfbToggle::On);

		$this->assertFalse($result->success, 'the row must still fail closed');
		$log = $this->log();
		$this->assertStringContainsString("reason={$reason}", $log, 'the earlier gate must name the rejection');
		$this->assertStringNotContainsString('stage=plaintext', $log,
			'the sanity scan must not pre-empt a gate that already refuses these bytes');
		$this->assertSame(self::SERVED, file_get_contents("{$base}.orig"),
			'the previously served payload must survive');
	}

	/**
	 * Scenario: an archive list whose rows carry commas.
	 *   Given a DNSBL feed (no IP version) or an IPv4 or IPv6 feed, delivered as $kind.
	 *   When its member holds a one-line list, a remark with commas and an Adblock rule with commas.
	 *   Then a DNSBL feed is published as delivered in every archive kind, and only an IP ZIP has
	 *        its one-line list split into lines, with the remark kept whole.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string, 3: string}>
	 */
	public static function commaRows(): array
	{
		$dnsbl = "a.example # http://a.example/x,b.example,y\nc.example,d.example\n"
			. "||ads.example^\$domain=a.example,b.example\n";
		$ip = "192.0.2.1 # http://a.example/x,198.51.100.9,y\n192.0.2.2,192.0.2.3\n";
		return [
			'DNSBL zip is read as delivered'  => ['zip', '', $dnsbl, $dnsbl],
			'DNSBL gzip is read as delivered' => ['gz', '', $dnsbl, $dnsbl],
			'IPv4 zip splits its list, not its remark' => ['zip', '_v4', $ip,
				"192.0.2.1 # http://a.example/x,198.51.100.9,y\n192.0.2.2\n192.0.2.3\n"],
			'IPv4 gzip is read as delivered'  => ['gz', '_v4', $ip, $ip],
			'IPv6 zip splits its list, not its remark' => ['zip', '_v6',
				"2001:db8::1 # http://a.example/x,2001:db8::9,y\n2001:db8::2,2001:db8::3\n",
				"2001:db8::1 # http://a.example/x,2001:db8::9,y\n2001:db8::2\n2001:db8::3\n"],
		];
	}

	#[DataProvider('commaRows')]
	public function test_only_an_ip_zip_list_is_split_at_its_commas(
		string $kind,
		string $vtype,
		string $payload,
		string $published
	): void {
		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, $payload, $base, PfbToggle::Off, $vtype);

		$this->assertTrue($result->success, 'a list with commas must ingest');
		$this->assertSame($published, file_get_contents("{$base}.orig"));
	}

	private static function payload(string $name): string
	{
		switch ($name) {
			case 'html':
				return self::HTML_ERROR;
			case 'nul':
				return self::NUL_BEARING;
			case 'empty':
				return '';
			case 'healthy':
				return self::HEALTHY;
		}
		throw new InvalidArgumentException("unknown payload fixture [{$name}]");
	}

	/** Put a healthy list in service so a refused refresh has something to preserve. */
	private function seedPublication(): string
	{
		$base = "{$this->dir}/feed";
		$this->assertNotFalse(file_put_contents("{$base}.orig", self::SERVED));
		return $base;
	}

	private function log(): string
	{
		return is_file($GLOBALS['pfb']['log']) ? (string) file_get_contents($GLOBALS['pfb']['log']) : '';
	}

	/**
	 * Build the archive with the same absolute binaries pfb_download() extracts with, so
	 * a host whose tar/bzip2 cannot round-trip the fixture fails loudly here instead of
	 * quietly not exercising the gate.
	 */
	private function archiveFixture(string $kind, string $payload): string
	{
		$member = "{$this->dir}/payload.txt";
		$this->assertNotFalse(file_put_contents($member, $payload));
		switch ($kind) {
			case 'gz':
				$path = "{$this->dir}/feed.gz";
				$this->assertNotFalse(file_put_contents($path, gzencode($payload)));
				return $path;
			case 'bz2':
				$path = "{$this->dir}/feed.bz2";
				exec('/usr/bin/bzip2 -zc ' . escapeshellarg($member) . ' > ' . escapeshellarg($path), $out, $rc);
				$this->assertSame(0, $rc, '/usr/bin/bzip2 could not build the fixture');
				return $path;
			case 'zip':
				$path = "{$this->dir}/feed.zip";
				$zip = new ZipArchive();
				$this->assertTrue($zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE));
				$this->assertTrue($zip->addFromString('payload.txt', $payload));
				$this->assertTrue($zip->close());
				exec(escapeshellarg(pfb_test_tar()) . ' -tf ' . escapeshellarg($path) . ' >/dev/null 2>&1', $out, $rc);
				$this->assertSame(0, $rc, 'the archive tool cannot read ZIP on this host; the appliance uses bsdtar');
				return $path;
			case 'tar':
				$path = "{$this->dir}/feed.tar";
				exec(escapeshellarg(pfb_test_tar()) . ' -cf ' . escapeshellarg($path) . ' -C ' . escapeshellarg($this->dir)
					. ' payload.txt', $out, $rc);
				$this->assertSame(0, $rc, 'the archive tool could not build the fixture');
				return $path;
		}
		throw new InvalidArgumentException("unknown archive kind [{$kind}]");
	}

	/**
	 * Keep local capability skips: PHP exec() uses /bin/sh, and older dash aborts on
	 * the ZIP pipeline's `set -o pipefail`. PHPUnit CI supplies a capable shell;
	 * FreeBSD sh supports it natively.
	 */
	private function requirePipefailShell(): void
	{
		$out = [];
		$rc = 1;
		// `set -e` is what makes the probe loud. Without it $rc is the ECHO's status, so a
		// shell that only WARNS on an unsupported option (bash 3.2) reports a capability it
		// does not have and the ZIP rows run with no pipefail, hiding the issue #819 class.
		exec('{ set -e; set -o pipefail; /bin/echo pfbpipefail; } 2>/dev/null', $out, $rc);
		if ($rc !== 0 || ($out[0] ?? '') !== 'pfbpipefail') {
			$this->markTestSkipped(
				"/bin/sh cannot 'set -o pipefail' (exit {$rc}); the ZIP arm's extraction pipeline "
				. 'never runs on this host'
			);
		}
	}

	private function downloadArchive(string $kind, string $payload, string $base, PfbToggle $flag, string $vtype = ''): PfbDownloadResult
	{
		if ($kind === 'zip') {
			$this->requirePipefailShell();
		}
		$source = $this->archiveFixture($kind, $payload);
		PfbConfig::write('gen/pfb_feed_sanity', $flag);
		$this->assertSame($flag, PfbConfig::read('gen/pfb_feed_sanity'), 'the scan flag must be set for this row');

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
		$this->assertGreaterThan(
			0,
			$port,
			'loopback HTTP fixture unavailable; ' . implode(' | ', $failures)
		);

		return pfb_download(new PfbDownloadRequest(
			listUrl: "http://127.0.0.1:{$port}/feed",
			downloadPath: $base,
			flex: FALSE,
			header: self::HEADER,
			format: '',
			logType: 1,
			versionType: $vtype,
			timeout: 30,
			type: '',
		));
	}
}
