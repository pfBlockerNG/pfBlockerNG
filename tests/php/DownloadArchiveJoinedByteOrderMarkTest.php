<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/HttpFixtureReadiness.php';

/**
 * Issue #5331 -- an archive feed joins its files into one '.orig', and the finishing
 * step decodes that whole file as UTF-16 or UTF-32 when it starts with a byte-order
 * mark. With more than one file, the files after the first are not in that encoding,
 * so decoding them loses their entries.
 *
 * Every row drives the real pfb_download() over a loopback body, one row per archive
 * arm (tar.gz, tar.bz2, tar, zip):
 * - several files with the mark first: the download fails, the log names it, and the
 *   '.orig' already in service stays byte-identical;
 * - one UTF-16 file: still decoded, as before;
 * - several files with no mark: published as before;
 * - a plain .gz or .bz2 body (no tar inside) with a mark: still decoded, as before.
 * The refusal helper is also called directly, for the rows a download cannot reach.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_archive_joined_mark_refusal')]
final class DownloadArchiveJoinedByteOrderMarkTest extends TestCase
{
	/** The first file: UTF-16LE with its byte-order mark. */
	private const UTF16_FIRST = "\xFF\xFEf\x00i\x00r\x00s\x00t\x00.\x00e\x00x\x00a\x00m\x00p\x00l\x00e\x00\n\x00";

	/** The same entry as UTF-8, which is what a decoded single file must publish. */
	private const UTF16_FIRST_DECODED = "first.example\n";

	private const PLAIN_SECOND = "second.example\nthird.example\n";

	private const PLAIN_FIRST = "fourth.example\n";

	/** Bytes already in service: a refused refresh must leave them untouched. */
	private const SERVED = "served.example\n";

	private const HEADER = 'pfB_ArcMark_v4';

	private const REJECT = 'pfb_validate: REJECT feed=' . self::HEADER . ' stage=member reason=multi_member_byte_order_mark';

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
		$this->dir = sys_get_temp_dir() . '/pfb_joined_mark_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->dir, 0777, TRUE));
		foreach (['log', 'errlog', 'pnow', 'dbdir', 'mime_types', 'tar', 'timeout'] as $key) {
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

	/** @return array<string, array{0: string}> */
	public static function archiveKinds(): array
	{
		return [
			'tar.gz'  => ['tgz'],
			'tar.bz2' => ['tbz'],
			'tar'     => ['tar'],
			'zip'     => ['zip'],
		];
	}

	/**
	 * Scenario: an archive whose first file is UTF-16 and whose second file is UTF-8.
	 *   Given a list already in service.
	 *   When the update downloads that archive.
	 *   Then the download fails, the log says why, and the list in service is kept.
	 */
	#[DataProvider('archiveKinds')]
	public function test_several_files_with_a_leading_mark_are_refused_and_the_list_is_kept(string $kind): void
	{
		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, [
			'a-first.txt'  => self::UTF16_FIRST,
			'b-second.txt' => self::PLAIN_SECOND,
		], $base);

		$this->assertFalse($result->success, 'the joined text cannot be decoded as one encoding');
		$this->assertStringContainsString(self::REJECT . ' detected=2 files, UTF-16LE', $this->log(),
			'the refusal must say why the update failed');
		$this->assertSame(self::SERVED, file_get_contents("{$base}.orig"),
			'a refused refresh must leave the list in service byte-identical');
	}

	/** A single UTF-16 file is still decoded to UTF-8, as before. */
	#[DataProvider('archiveKinds')]
	public function test_a_single_utf16_file_is_still_decoded(string $kind): void
	{
		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, ['a-first.txt' => self::UTF16_FIRST], $base);

		$this->assertTrue($result->success, 'a single UTF-16 file must keep ingesting');
		$this->assertSame(self::UTF16_FIRST_DECODED, file_get_contents("{$base}.orig"),
			'the single file must be published decoded');
		$this->assertStringNotContainsString('multi_member_byte_order_mark', $this->log());
	}

	/**
	 * Links are not files: tar writes no bytes for a symbolic or hard link, so one UTF-16
	 * file with a link to it is still one file and is still decoded.
	 */
	public function test_link_entries_do_not_count_as_files(): void
	{
		$src = "{$this->dir}/src";
		$this->assertTrue(mkdir($src));
		$this->assertNotFalse(file_put_contents("{$src}/a-first.txt", self::UTF16_FIRST));
		$this->assertTrue(symlink('a-first.txt', "{$src}/b-symlink"));
		$this->assertTrue(link("{$src}/a-first.txt", "{$src}/c-hardlink"));
		$tar = "{$this->dir}/feed.tar";
		exec(escapeshellarg(pfb_test_tar()) . ' -cf ' . escapeshellarg($tar) . ' -C ' . escapeshellarg($src)
			. ' a-first.txt b-symlink c-hardlink', $out, $rc);
		$this->assertSame(0, $rc, 'the archive tool could not build the fixture');

		$base = $this->seedPublication();
		$result = $this->downloadArchive('tar', [], $base, $tar);

		$this->assertTrue($result->success, 'a link entry is not a second file');
		$this->assertSame(self::UTF16_FIRST_DECODED, file_get_contents("{$base}.orig"));
		$this->assertStringNotContainsString('multi_member_byte_order_mark', $this->log());
	}

	/**
	 * The file count is taken in the shell, so PHP receives one line however long the
	 * listing is: a listing of 200,000 entries must not be held in PHP's memory.
	 */
	public function test_a_long_listing_is_counted_without_holding_it_in_memory(): void
	{
		$this->requirePipefailShell();
		$stub = "{$this->dir}/tar-stub";
		$this->assertNotFalse(file_put_contents($stub, "#!/bin/sh\n"
			. "awk 'BEGIN { for (i = 0; i < 200000; i++) print \"-rw-r--r--  0 0 0 0 Jan  1  2026 member-\" i; "
			. "print \"drwxr-xr-x  0 0 0 0 Jan  1  2026 folder/\" }'\n"));
		$this->assertTrue(chmod($stub, 0755));
		$staged = "{$this->dir}/staged";
		$this->assertNotFalse(file_put_contents($staged, self::UTF16_FIRST . self::PLAIN_SECOND));
		$GLOBALS['pfb']['tar'] = $stub;

		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$refusal = pfb_archive_joined_mark_refusal("{$this->dir}/feed.tar", $staged, 0);
		$grown = memory_get_peak_usage() - $before;

		$this->assertSame('200000 files, UTF-16LE', $refusal, 'every regular entry is counted, the folder is not');
		$this->assertLessThan(1048576, $grown, "the listing must not be read into PHP ({$grown} bytes of peak growth)");
	}

	/** A single UTF-16 file inside a folder is still one file, so it is still decoded. */
	public function test_a_folder_entry_does_not_count_as_a_file(): void
	{
		$base = $this->seedPublication();
		$result = $this->downloadArchive('tar', ['lists/a-first.txt' => self::UTF16_FIRST], $base);

		$this->assertTrue($result->success, 'a folder entry is not a second file');
		$this->assertSame(self::UTF16_FIRST_DECODED, file_get_contents("{$base}.orig"));
		$this->assertStringNotContainsString('multi_member_byte_order_mark', $this->log());
	}

	/** Several files with no mark are joined and published as before. */
	#[DataProvider('archiveKinds')]
	public function test_several_files_without_a_mark_are_unchanged(string $kind): void
	{
		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, [
			'a-first.txt'  => self::PLAIN_FIRST,
			'b-second.txt' => self::PLAIN_SECOND,
		], $base);

		$this->assertTrue($result->success, 'a plain multi-file archive must keep ingesting');
		$this->assertSame(self::PLAIN_FIRST . self::PLAIN_SECOND, file_get_contents("{$base}.orig"),
			'the files must be joined in archive order');
		$this->assertStringNotContainsString('multi_member_byte_order_mark', $this->log());
	}

	/** @return array<string, array{0: string}> */
	public static function compressedKinds(): array
	{
		return [
			'gzip'  => ['gz'],
			'bzip2' => ['bz2'],
		];
	}

	/** A .gz or .bz2 that holds one UTF-16 text, not a tar, is one file: still decoded. */
	#[DataProvider('compressedKinds')]
	public function test_a_compressed_utf16_text_without_tar_is_still_decoded(string $kind): void
	{
		$base = $this->seedPublication();
		$result = $this->downloadArchive($kind, ['a-first.txt' => self::UTF16_FIRST], $base);

		$this->assertTrue($result->success, 'a compressed single text must keep ingesting');
		$this->assertSame(self::UTF16_FIRST_DECODED, file_get_contents("{$base}.orig"),
			'the single text must be published decoded');
		$this->assertStringNotContainsString('multi_member_byte_order_mark', $this->log());
	}

	/**
	 * When the archive cannot be listed and the joined text starts with a mark, the
	 * number of files is unknown, so the archive is refused rather than decoded.
	 */
	public function test_an_archive_that_cannot_be_listed_is_refused_when_a_mark_is_present(): void
	{
		$staged = "{$this->dir}/staged";
		$this->assertNotFalse(file_put_contents($staged, self::UTF16_FIRST . self::PLAIN_SECOND));
		$GLOBALS['pfb']['tar'] = '/bin/false';

		$this->assertSame('file count unknown, UTF-16LE',
			pfb_archive_joined_mark_refusal("{$this->dir}/missing.tar", $staged, 0));
	}

	/** Two count lines are not one file count, so a marked archive stays refused. */
	public function test_two_count_lines_leave_the_file_count_unknown(): void
	{
		$this->installTimeout(<<<'SH'
printf '%s\n' 2 3
exit 0
SH);
		$refusal = pfb_archive_joined_mark_refusal("{$this->dir}/feed.tar", $this->markedStage(), 0);

		$this->assertSame('file count unknown, UTF-16LE', $refusal,
			'expected file count unknown, UTF-16LE, actual ' . var_export($refusal, TRUE));
	}

	/** A count that is not all digits is not a file count, so a marked archive stays refused. */
	public function test_a_non_digit_count_leaves_the_file_count_unknown(): void
	{
		$this->installTimeout(<<<'SH'
printf '%s\n' abc
exit 0
SH);
		$refusal = pfb_archive_joined_mark_refusal("{$this->dir}/feed.tar", $this->markedStage(), 0);

		$this->assertSame('file count unknown, UTF-16LE', $refusal,
			'expected file count unknown, UTF-16LE, actual ' . var_export($refusal, TRUE));
	}

	/** A member listing that hits the time limit leaves the file count unknown, and the log names it. */
	public function test_a_member_listing_that_hits_the_time_limit_leaves_the_file_count_unknown(): void
	{
		$this->installTimeout("exit 124\n");
		$refusal = pfb_archive_joined_mark_refusal("{$this->dir}/feed.tar", $this->markedStage(), 0);
		$log = $this->log();

		$this->assertSame('file count unknown, UTF-16LE', $refusal,
			'expected file count unknown, UTF-16LE, actual ' . var_export($refusal, TRUE));
		$this->assertStringContainsString('member listing timed out', $log,
			"expected the log to contain \"member listing timed out\", actual log:\n{$log}");
	}

	/** With no mark there is nothing to refuse, and the archive is not listed at all. */
	public function test_text_without_a_mark_is_not_refused_even_if_listing_would_fail(): void
	{
		$staged = "{$this->dir}/staged";
		$this->assertNotFalse(file_put_contents($staged, self::PLAIN_FIRST . self::PLAIN_SECOND));
		$GLOBALS['pfb']['tar'] = '/bin/false';

		$this->assertNull(pfb_archive_joined_mark_refusal("{$this->dir}/missing.tar", $staged, 0));
	}

	/** A failed extraction keeps its own failure: the refusal does not claim it. */
	public function test_a_failed_extraction_is_left_to_its_exit_code(): void
	{
		$staged = "{$this->dir}/staged";
		$this->assertNotFalse(file_put_contents($staged, self::UTF16_FIRST . self::PLAIN_SECOND));
		$GLOBALS['pfb']['tar'] = '/bin/false';

		$this->assertNull(pfb_archive_joined_mark_refusal("{$this->dir}/missing.tar", $staged, 1));
	}

	/** Every mark the finishing step decodes is named in the refusal. */
	#[DataProvider('marks')]
	public function test_each_decoded_mark_is_refused_in_a_tar_of_several_files(string $mark, string $name): void
	{
		$base = $this->seedPublication();
		$result = $this->downloadArchive('tar', [
			'a-first.txt'  => $mark . "x\x00\x00\x00",
			'b-second.txt' => self::PLAIN_SECOND,
		], $base);

		$this->assertFalse($result->success);
		$this->assertStringContainsString(self::REJECT . " detected=2 files, {$name}", $this->log());
		$this->assertSame(self::SERVED, file_get_contents("{$base}.orig"));
	}

	/** @return array<string, array{0: string, 1: string}> */
	public static function marks(): array
	{
		return [
			'UTF-16BE' => ["\xFE\xFF", 'UTF-16BE'],
			'UTF-32LE' => ["\xFF\xFE\x00\x00", 'UTF-32LE'],
			'UTF-32BE' => ["\x00\x00\xFE\xFF", 'UTF-32BE'],
		];
	}

	/** Put a list in service so a refused refresh has something to keep. */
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
	 * Build the archive with its files in the given order, using the archive tool
	 * pfb_download() extracts with, so the fixture is what the arm really reads.
	 *
	 * @param array<string, string> $files name => bytes, in archive order
	 */
	private function archiveFixture(string $kind, array $files): string
	{
		$src = "{$this->dir}/src";
		$this->assertTrue(mkdir($src));
		foreach ($files as $name => $bytes) {
			if (str_contains($name, '/')) {
				@mkdir($src . '/' . dirname($name), 0777, TRUE);
			}
			$this->assertNotFalse(file_put_contents("{$src}/{$name}", $bytes));
		}
		$names = implode(' ', array_map('escapeshellarg', array_keys($files)));
		if ($kind === 'zip') {
			$path = "{$this->dir}/feed.zip";
			$zip = new ZipArchive();
			$this->assertTrue($zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE));
			foreach ($files as $name => $bytes) {
				$this->assertTrue($zip->addFromString($name, $bytes));
			}
			$this->assertTrue($zip->close());
			exec(escapeshellarg(pfb_test_tar()) . ' -tf ' . escapeshellarg($path) . ' >/dev/null 2>&1', $out, $rc);
			$this->assertSame(0, $rc, 'the archive tool cannot read ZIP on this host; the appliance uses bsdtar');
			return $path;
		}
		$tar = "{$this->dir}/feed.tar";
		$members = str_contains($names, '/') ? escapeshellarg(dirname(array_key_first($files))) : $names;
		exec(escapeshellarg(pfb_test_tar()) . ' -cf ' . escapeshellarg($tar) . ' -C ' . escapeshellarg($src)
			. " {$members}", $out, $rc);
		$this->assertSame(0, $rc, 'the archive tool could not build the fixture');
		switch ($kind) {
			case 'tar':
				return $tar;
			case 'gz':
				$path = "{$this->dir}/feed.gz";
				$this->assertNotFalse(file_put_contents($path, gzencode(implode('', $files))));
				return $path;
			case 'bz2':
				$path = "{$this->dir}/feed.bz2";
				$this->assertNotFalse(file_put_contents("{$this->dir}/plain", implode('', $files)));
				exec('/usr/bin/bzip2 -zc ' . escapeshellarg("{$this->dir}/plain") . ' > ' . escapeshellarg($path), $out, $rc);
				$this->assertSame(0, $rc, '/usr/bin/bzip2 could not build the fixture');
				return $path;
			case 'tgz':
				$path = "{$this->dir}/feed.tgz";
				$this->assertNotFalse(file_put_contents($path, gzencode((string) file_get_contents($tar))));
				return $path;
			case 'tbz':
				$path = "{$this->dir}/feed.tbz";
				exec('/usr/bin/bzip2 -zc ' . escapeshellarg($tar) . ' > ' . escapeshellarg($path), $out, $rc);
				$this->assertSame(0, $rc, '/usr/bin/bzip2 could not build the fixture');
				return $path;
		}
		throw new InvalidArgumentException("unknown archive kind [{$kind}]");
	}

	/** The archive time limit is replaced whole: the stub ignores the bounded command it is given. */
	private function installTimeout(string $body): void
	{
		$path = "{$this->dir}/timeout";
		$this->assertNotFalse(file_put_contents($path, "#!/bin/sh\n{$body}"),
			"expected to write {$path}, actual write failed");
		$this->assertTrue(chmod($path, 0755), "expected {$path} mode 0755, actual chmod failed");
		$GLOBALS['pfb']['timeout'] = $path;
	}

	private function markedStage(): string
	{
		$staged = "{$this->dir}/staged";
		$this->assertNotFalse(file_put_contents($staged, self::UTF16_FIRST),
			"expected to write {$staged}, actual write failed");
		return $staged;
	}

	/**
	 * PHP exec() uses /bin/sh, and older dash aborts on the archive pipelines'
	 * `set -o pipefail`. PHPUnit CI supplies a capable shell; FreeBSD sh supports it.
	 */
	private function requirePipefailShell(): void
	{
		$out = [];
		$rc = 1;
		exec('{ set -e; set -o pipefail; /bin/echo pfbpipefail; } 2>/dev/null', $out, $rc);
		if ($rc !== 0 || ($out[0] ?? '') !== 'pfbpipefail') {
			$this->markTestSkipped("/bin/sh cannot 'set -o pipefail' (exit {$rc}); the archive pipeline never runs on this host");
		}
	}

	/**
	 * @param array<string, string> $files
	 * @param string|null $prebuilt an archive already built by the row, served instead of $files
	 */
	private function downloadArchive(string $kind, array $files, string $base, ?string $prebuilt = NULL): PfbDownloadResult
	{
		$this->requirePipefailShell();
		$source = $prebuilt ?? $this->archiveFixture($kind, $files);
		PfbConfig::write('gen/pfb_feed_sanity', PfbToggle::Off);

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
				['READY_TOKEN' => $nonce, 'PATH' => (string) getenv('PATH')]
			);
			if (!is_resource($proc)) {
				$failures[] = 'port 0: process=proc_open failed';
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
				proc_close($proc);
				$failures[] = sprintf('port %d: stderr=%s', $candidate, trim((string) @file_get_contents($stderr)));
			}
		}
		$this->assertGreaterThan(0, $port, 'loopback HTTP fixture unavailable; ' . implode(' | ', $failures));

		return pfb_download(new PfbDownloadRequest(
			listUrl: "http://127.0.0.1:{$port}/feed",
			downloadPath: $base,
			flex: FALSE,
			header: self::HEADER,
			format: '',
			logType: 1,
			versionType: '',
			timeout: 30,
			type: '',
		));
	}
}
