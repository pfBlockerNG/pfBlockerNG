<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Name 'pfbreplaced': a file that is replaced after its first check. The open and the later checks see the new one, which has $names names. */
final class ReplacedFileStream
{
	/** @var resource */
	public $context;
	public static int $checks = 0;
	public static int $names = 1;
	/** what the opened handle is */
	public static int $type = 0100000;
	private int $at = 0;
	private const CONTENT = "7\n";

	/** @return array<string, int> */
	private static function file(int $inode): array
	{
		return ['dev' => 1, 'ino' => $inode, 'mode' => 0100644, 'nlink' => 1, 'uid' => 0, 'gid' => 0, 'rdev' => 0,
			'size' => strlen(self::CONTENT), 'atime' => 0, 'mtime' => 0, 'ctime' => 0, 'blksize' => -1, 'blocks' => -1];
	}

	/** @return array<string, int> */
	public function url_stat(string $path, int $flags): array
	{
		return self::file(self::$checks++ === 0 ? 1 : 2);
	}

	/** @return array<string, int> */
	public function stream_stat(): array
	{
		return ['mode' => self::$type | 0644, 'nlink' => self::$names] + self::file(2);
	}

	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
	{
		return TRUE;
	}

	public function stream_read(int $count): string
	{
		$part = substr(self::CONTENT, $this->at, $count);
		$this->at += strlen($part);
		return $part;
	}

	public function stream_eof(): bool
	{
		return $this->at >= strlen(self::CONTENT);
	}
}

/** Name 'pfbowner://': every file is a plain configuration that names the module and belongs to user $uid. */
final class OwnedFileStream
{
	/** @var resource */
	public $context;
	public static int $uid = 0;
	private int $at = 0;
	private const CONTENT = "server:\npython-script: pfb_unbound.py\n";

	/** @return array<string, int> */
	public function url_stat(string $path, int $flags): array
	{
		return ['dev' => 1, 'ino' => 1, 'mode' => 0100640, 'nlink' => 1, 'uid' => self::$uid, 'gid' => 0, 'rdev' => 0,
			'size' => strlen(self::CONTENT), 'atime' => 0, 'mtime' => 0, 'ctime' => 0, 'blksize' => -1, 'blocks' => -1];
	}

	/** @return array<string, int> */
	public function stream_stat(): array
	{
		return $this->url_stat('', 0);
	}

	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
	{
		return TRUE;
	}

	public function stream_read(int $count): string
	{
		$part = substr(self::CONTENT, $this->at, $count);
		$this->at += strlen($part);
		return $part;
	}

	public function stream_eof(): bool
	{
		return $this->at >= strlen(self::CONTENT);
	}
}

/**
 * The small files of the DNSBL module and the DNS proxy in the Resolver's folder are read only as a regular file of a size such a
 * file has. Anything else of that name gives the answer a missing file gives, at once. A second name does not matter: the module
 * writes its counts in place, so it would stay. The settings and the manifest are read only as the package's own file with one name.
 */
#[CoversFunction('pfb_unbound_py_marker_generation')]
#[CoversFunction('pfb_unbound_py_swap_fits_ram')]
#[CoversFunction('pfb_emit_entry_reject_stats')]
#[CoversFunction('pfb_py_sync_status_list_open')]
#[CoversFunction('pfb_dns_proxy_ready')]
#[CoversFunction('pfb_dns_proxy_running_command')]
#[CoversFunction('pfb_dns_proxy_gateway_changed')]
#[CoversFunction('pfb_dns_proxy_decider_changed')]
#[CoversFunction('pfb_dnsbl_query')]
#[CoversFunction('pfb_unbound_py_manifest_raw_paths')]
#[CoversFunction('pfb_unbound_py_resident_files')]
#[CoversFunction('pfb_unbound_py_module_wired')]
#[CoversFunction('pfb_dnsbl_manifest_current')]
#[CoversFunction('pfb_unbound_py_feeds_to_hold')]
#[CoversFunction('pfb_unbound_py_distinct_lines_bytes')]
#[CoversFunction('pfb_unbound_py_module_fingerprint')]
#[CoversFunction('pfb_dnsbl_loaded_fingerprint')]
final class ModuleFileReadTest extends TestCase
{
	private const STATUS = '[{"facility":"dnsbl","item":"pfb_py_sources.json","stage":"parse","message":"m","first_seen":1,"last_seen":2}]';
	private const HEADROOM = 64 * 1024 * 1024;

	private string $dir;
	/** @var array<string, array{bool, mixed}> */
	private array $saved = [];
	private ?int $writer = NULL;

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_valid_pids', 'pfb_test_sysctl', 'pfb_test_unbound_py_sentinel_published'] as $name) {
			$this->saved[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$dir = $this->dir = sys_get_temp_dir() . '/pfb_module_read_' . bin2hex(random_bytes(6));
		mkdir("{$dir}/proxy/bin/any", 0755, TRUE);
		file_put_contents("{$dir}/proxy/bin/any/pfb-dns", 'binary');
		file_put_contents("{$dir}/decider.py", 'code');
		file_put_contents("{$dir}/pid", "4242\n");
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'dnsbldir'                  => $dir,
			'dbdir'                     => $dir,
			'log'                       => "{$dir}/pfblockerng.log",
			'errlog'                    => "{$dir}/error.log",
			'supp'                      => 'off',
			'dnsbl'                     => PfbToggle::Off,	// the metrics then read no database
			'unbound_py_count'          => "{$dir}/pfb_py_count",
			'unbound_py_regex_count'    => "{$dir}/pfb_py_regex_count",
			'unbound_py_resident_count' => "{$dir}/pfb_py_resident_count",
			'unbound_py_sources'        => "{$dir}/pfb_py_sources.json",
			'unbound_py_top1m'          => "{$dir}/pfb_py_top1m.txt",
			'unbound_py_conf'           => "{$dir}/pfb_unbound.ini",
			'unbound_py_hsts'           => "{$dir}/pfb_py_hsts.txt",
			'dns_proxy_pidfile'         => "{$dir}/pid",
			'dns_proxy_ready'           => "{$dir}/pfb_dns_ready",
			'dns_proxy_gateway_applied' => "{$dir}/pfb_dns_ready.sha256",
			'dns_proxy_decider_applied' => "{$dir}/pfb_dns_decider.applied",
			'dns_proxy_decider_src'     => array_fill(0, 7, "{$dir}/decider.py"),
		]);
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb_test_valid_pids'] = ["{$dir}/pid" => TRUE];
		file_put_contents("{$dir}/pfb_py_hsts.txt", "example.com\n");
	}

	protected function tearDown(): void
	{
		$this->stopWriter();
		foreach ($this->saved as $name => [$had, $value]) {
			if ($had) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		rmdir_recursive($this->dir);
	}

	/** While a pipe has the name, another process writes $content to it again and again: a helper writes to the pipe, so no test run hangs. */
	private function pipe(string $path, string $content): void
	{
		posix_mkfifo($path, 0600);
		$pid = pcntl_fork();
		$this->assertNotSame(-1, $pid);
		if ($pid === 0) {
			pcntl_alarm(60);	// ends it also when the test run was stopped
			while (TRUE) {
				$fh = @fopen($path, 'w');
				if ($fh !== FALSE) {
					@fwrite($fh, $content);
					fclose($fh);
				}
				usleep(1000);
			}
		}
		$this->writer = $pid;
	}

	private function stopWriter(): void
	{
		if ($this->writer !== NULL) {
			posix_kill($this->writer, SIGKILL);
			pcntl_waitpid($this->writer, $status);
			$this->writer = NULL;
		}
	}

	/** Put $kind at $path in place of the plain file. */
	private function put(string $path, string $kind, string $content, int $cap = 0): void
	{
		@unlink($path);
		switch ($kind) {
			case 'missing':
				break;
			case 'a pipe':
				$this->pipe($path, $content);
				break;
			case 'a folder':
				mkdir($path);
				break;
			case 'a link':
				file_put_contents("{$this->dir}/other", $content);
				symlink("{$this->dir}/other", $path);
				break;
			case 'a second name':
				file_put_contents($path, $content);
				link($path, "{$this->dir}/other");
				break;
			case 'too large':
				// The same first line, and blanks that no parser minds
				file_put_contents($path, $content . str_repeat(' ', $cap + 1 - strlen($content)));
				break;
			case 'no digits':
				file_put_contents($path, "12a\n");
				break;
			default:
				$this->fail("unknown kind {$kind}");
		}
	}

	/** Room for the headroom and $entries entries. */
	private static function room(int $entries): bool
	{
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{"version":1,"config":{},"feeds":[]}');
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'], "[MAIN]\npython_hsts = off\n");
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + $entries * PFB_UNBOUND_PY_BYTES_PER_ENTRY);
		return pfb_unbound_py_swap_fits_ram();
	}

	/** @return array<string, array{string, string, callable(string):mixed, mixed, mixed, int, bool}> name, content, reader, answer, answer when missing, largest size, a number */
	private static function files(): array
	{
		$beside = static function (callable $read): callable {
			return static function (string $dir) use ($read): mixed {
				file_put_contents("{$dir}/pfb_py_count", "10\n");
				return $read($dir);
			};
		};
		return [
			'the reload number the module applied'  => ['pfb_py_reload.applied', "5\n",
				static fn (string $dir): int => pfb_unbound_py_marker_generation("{$dir}/pfb_py_reload.applied"), 5, 0, 64, TRUE],
			'the command number the module applied' => ['pfb_py_control.applied', "5\n",
				static fn (string $dir): mixed => pfb_unbound_py_write_control('disable', '', '', 0), 6, 1, 64, TRUE],
			'the command' => ['pfb_py_control', '{"seq":5}',
				static fn (string $dir): mixed => pfb_unbound_py_write_control('disable', '', '', 0), 6, 1, 1024, FALSE],
			'the count of loaded names' => ['pfb_py_count', "10\n", static fn (): bool => self::room(10), TRUE, FALSE, 64, TRUE],
			'the count of regex rules' => ['pfb_py_regex_count', "5\n", $beside(static fn (): bool => self::room(10)), FALSE, TRUE, 64, TRUE],
			'the count of the other lists' => ['pfb_py_resident_count', "5\n", $beside(static fn (): bool => self::room(10)), FALSE, TRUE, 64, TRUE],
			'the refused entries' => ['pfb_py_reject_stats.json', '[{"feed":"FeedA","group":"G","shape":3,"wire_cap":0}]',
				static function (string $dir): bool {
					@unlink("{$dir}/pfblockerng.log");
					pfb_emit_entry_reject_stats("{$dir}/pfb_py_reject_stats.json");
					return str_contains((string) @file_get_contents("{$dir}/pfblockerng.log"), 'FeedA');
				}, TRUE, FALSE, 4194304, FALSE],
			'the module status' => ['pfb_py_status.json', self::STATUS,
				static fn (string $dir): array => array_column(pfb_py_sync_status_list_open($dir), 'item'), ['pfb_py_sources.json'], [], 1048576, FALSE],
			'the module status in the metrics' => ['pfb_py_status.json', self::STATUS,
				static fn (): array => array_column(pfb_metrics_collect()['feed_failing'], 'feed'), ['pfb_py_sources.json'], [], 1048576, FALSE],
			'the ready file' => ['pfb_dns_ready', "4242\n", static fn (): bool => pfb_dns_proxy_ready(), TRUE, FALSE, 64, TRUE],
			'the record of the gateway' => ['pfb_dns_ready.sha256', hash('sha256', 'binary') . "\n",
				static fn (string $dir): bool => pfb_dns_proxy_gateway_changed("{$dir}/proxy"), FALSE, TRUE, 1024, FALSE],
			'the record of the decider' => ['pfb_dns_decider.applied', str_repeat(md5('code'), 7) . "\n",
				static fn (): bool => pfb_dns_proxy_decider_changed(), FALSE, TRUE, 1024, FALSE],
		];
	}

	/** @return iterable<string, array{string, string}> */
	public static function unusable(): iterable
	{
		foreach (self::files() as $file => $row) {
			$kinds = ['missing', 'a pipe', 'a link', 'a folder', 'too large'];
			if ($row[6]) {
				$kinds[] = 'no digits';
			}
			foreach ($kinds as $kind) {
				yield "{$file}: {$kind}" => [$file, $kind];
			}
		}
	}

	#[DataProvider('unusable')]
	public function testAFileThatIsNoPlainSmallFileCountsAsMissing(string $file, string $kind): void
	{
		[$name, $content, $read, $answer, $missing, $cap] = self::files()[$file];
		$path = "{$this->dir}/{$name}";
		file_put_contents($path, $content);
		chmod($path, 0644);
		$this->assertSame($answer, $read($this->dir), 'the plain file is read');
		array_map(static fn (string $left) => is_file($left) && unlink($left), glob("{$this->dir}/pfb_py_control*") ?: []);

		$this->put($path, $kind, $content, $cap);

		$this->assertSame($missing, $read($this->dir));
	}

	/** @return array<string, array{string}> */
	public static function names(): array
	{
		return array_map(static fn (string $file): array => [$file], array_combine(array_keys(self::files()), array_keys(self::files())));
	}

	#[DataProvider('names')]
	public function testAFileWithASecondNameIsRead(string $file): void
	{
		[$name, $content, $read, $answer] = self::files()[$file];
		$this->put("{$this->dir}/{$name}", 'a second name', $content);
		$this->assertSame($answer, $read($this->dir));
	}

	/** A file at the limit is whole; one above it is not used at all, never in part. */
	public function testAFileOfTheLargestSizeIsRead(): void
	{
		$path = "{$this->dir}/pfb_py_reload.applied";
		file_put_contents($path, str_pad("5\n", 64));
		$this->assertSame(5, pfb_unbound_py_marker_generation($path));
	}

	/** In one process the error log names such a file once, however often it is read. */
	public function testAFileThatIsTooLargeIsNamedOnceInTheErrorLog(): void
	{
		$this->put("{$this->dir}/pfb_py_status.json", 'too large', self::STATUS, 1048576);

		$this->assertSame([], pfb_py_sync_status_list_open($this->dir));
		$this->assertSame([], pfb_py_sync_status_list_open($this->dir));

		$this->assertSame(1, substr_count((string) @file_get_contents("{$this->dir}/error.log"), "{$this->dir}/pfb_py_status.json"));
	}

	/** The module renames its file into place at any moment, also while PHP opens it. */
	public function testAFileReplacedBetweenTheCheckAndTheOpenIsRead(): void
	{
		$this->assertTrue(stream_wrapper_register('pfbreplaced', ReplacedFileStream::class));
		ReplacedFileStream::$checks = 0;
		ReplacedFileStream::$names = 1;
		try {
			$this->assertSame(7, pfb_unbound_py_marker_generation('pfbreplaced://file'));
		} finally {
			stream_wrapper_unregister('pfbreplaced');
		}
	}

	/** The opened file has no name any more once the module has renamed the next one into place. Its content is whole. */
	public function testAFileReplacedRightAfterTheOpenIsRead(): void
	{
		$this->assertTrue(stream_wrapper_register('pfbreplaced', ReplacedFileStream::class));
		ReplacedFileStream::$checks = 1;	// no change between the check and the open
		ReplacedFileStream::$names = 0;
		try {
			$this->assertSame(7, pfb_unbound_py_marker_generation('pfbreplaced://file'));
		} finally {
			ReplacedFileStream::$names = 1;
			stream_wrapper_unregister('pfbreplaced');
		}
	}

	/** A name that is no regular file at any open is looked at twice, then given up. */
	public function testAFileIsLookedAtTwice(): void
	{
		$this->assertTrue(stream_wrapper_register('pfbreplaced', ReplacedFileStream::class));
		ReplacedFileStream::$checks = 0;
		ReplacedFileStream::$type = 0010000;
		try {
			$this->assertSame(0, pfb_unbound_py_marker_generation('pfbreplaced://file'));
			$this->assertSame(2, ReplacedFileStream::$checks);
		} finally {
			ReplacedFileStream::$type = 0100000;
			stream_wrapper_unregister('pfbreplaced');
		}
	}

	/** The digests of plain files are the ones an earlier version stored. */
	public function testTheFingerprintsOfPlainFilesAreAsBefore(): void
	{
		file_put_contents("{$this->dir}/a", "one\n");
		file_put_contents("{$this->dir}/b", '');
		file_put_contents("{$this->dir}/c", str_repeat("a line of a long list\n", 100000));
		link("{$this->dir}/c", "{$this->dir}/c.second");	// as the TOP1M list has while it is published
		$paths = ["{$this->dir}/a", "{$this->dir}/b", "{$this->dir}/c"];

		$this->assertSame(md5("{$paths[0]}:" . md5("one\n") . "\n{$paths[1]}:" . md5('') . "\n{$paths[2]}:" . md5_file($paths[2])),
			pfb_dnsbl_loaded_fingerprint($paths));
		$this->assertSame(md5("one\n") . md5('') . md5_file($paths[2]), pfb_unbound_py_module_fingerprint($paths));
		$this->assertFalse(pfb_unbound_py_module_fingerprint([$paths[0], "{$this->dir}/missing"]));
	}

	/** A name that was a regular file at the look and is a pipe at the open is not read. */
	public function testAListThatIsNoRegularFileAtTheOpenIsNotRead(): void
	{
		$this->assertTrue(stream_wrapper_register('pfbreplaced', ReplacedFileStream::class));
		ReplacedFileStream::$checks = 1;
		ReplacedFileStream::$type = 0010000;
		try {
			$this->assertSame(md5('pfbreplaced://file:-'), pfb_dnsbl_loaded_fingerprint(['pfbreplaced://file']));
			$this->assertNull(pfb_unbound_py_distinct_lines_bytes(['pfbreplaced://file']));
		} finally {
			ReplacedFileStream::$type = 0100000;
			stream_wrapper_unregister('pfbreplaced');
		}
	}

	public function testAModuleFileThatIsAPipeHasNoFingerprint(): void
	{
		$this->put("{$this->dir}/decider.py", 'a pipe', 'code');
		$this->assertFalse(pfb_unbound_py_module_fingerprint(["{$this->dir}/decider.py"]));
	}

	/** Only a plain published list with the same content counts as unchanged. */
	public function testAPublishedListThatIsALinkIsNotTheSameList(): void
	{
		$text = "a.example.com\nb.example.com\n";
		mkdir("{$this->dir}/stage");
		file_put_contents("{$this->dir}/stage/A.raw", $text);
		file_put_contents("{$this->dir}/A.raw", $text);
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'],
			'{"version":1,"config":{},"feeds":[{"raw":"A.raw","feed":"A","group":"G","log_flag":"1"}]}');
		$held = fn (): ?array => pfb_unbound_py_feeds_to_hold([['feed' => 'A', 'provenance' => 'feed']],
			['A' => ['bytes' => strlen($text), 'hash' => hash('xxh128', $text)]], "{$this->dir}/stage", static fn (): bool => TRUE);
		$this->assertNull($held(), 'the same list has not grown');

		$this->put("{$this->dir}/A.raw", 'a link', $text);

		$this->assertSame(['A' => "{$this->dir}/A.raw"], $held());
	}

	/** What is published is looked up in the package's own manifest only. */
	#[DataProvider('notOwn')]
	public function testAManifestThatIsNoOwnFileIsNotCurrent(string $kind): void
	{
		$path = $GLOBALS['pfb']['unbound_py_sources'];
		$json = (string) json_encode(['version' => 1, 'config' => pfb_unbound_py_manifest_settings(), 'feeds' => []]);
		file_put_contents($path, $json);
		$this->assertTrue(pfb_dnsbl_manifest_current([]));

		$this->put($path, $kind, $json);

		$this->assertFalse(pfb_dnsbl_manifest_current([]));
	}

	/** @return array<string, array{?string, int}> the module's count file, the number of the DNSBL_Regex row */
	public static function regexCounts(): array
	{
		return [
			'a count' => ["7\n", 7], 'no file' => [NULL, 2], 'no digits' => ["12a\n", 2], 'too large' => ['7' . str_repeat(' ', 64), 2],
		];
	}

	/** Without a count of the module, the row shows the rules that are configured. */
	#[DataProvider('regexCounts')]
	public function testTheRegexRowTakesTheCountOfTheModule(?string $content, int $rows): void
	{
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$from = strpos($source, '$py_regex_cnt = NULL;');
		$to = strpos($source, "dnsbl_stats_update('update', 'DNSBL_Regex', \$regex_cnt);");
		$this->assertIsInt($from);
		$this->assertIsInt($to);
		$GLOBALS['pfb']['dnsbl_regex'] = PfbToggle::On;
		$GLOBALS['pfb']['dnsbl_regex_list'] = base64_encode("^a\n^b\n");
		if ($content !== NULL) {
			file_put_contents("{$this->dir}/pfb_py_regex_count", $content);
		}
		$pfb = $GLOBALS['pfb'];
		$regex_cnt = NULL;

		eval(substr($source, $from, $to - $from) . '}');

		$this->assertSame($rows, $regex_cnt);
	}

	/** A wait reads the same name again and again while the module replaces the file. */
	public function testAReplacedFileIsReadAnew(): void
	{
		$path = "{$this->dir}/pfb_py_reload.applied";
		foreach ([1, 2, 3] as $number) {
			file_put_contents("{$path}.tmp", "{$number}\n");
			rename("{$path}.tmp", $path);
			$this->assertSame($number, pfb_unbound_py_marker_generation($path));
		}
	}

	/** With such a file the next change of the lists has a number of its own, and the module's answer to it ends the wait. */
	public function testAnAppliedNumberThatIsTooLongEndsWithTheNextLoad(): void
	{
		$applied = "{$this->dir}/pfb_py_reload.applied";
		file_put_contents("{$this->dir}/pfb_py_reload", "5\n");
		file_put_contents($applied, str_repeat('9', 65) . "\n");
		$this->assertTrue(pfb_dnsbl_reload_markers_differ($GLOBALS['pfb']), 'the lists do not count as loaded');
		$GLOBALS['pfb_test_unbound_py_sentinel_published'] = static function (string $path, int $number) use ($applied): void {
			file_put_contents("{$applied}.tmp", "{$number}\n");
			rename("{$applied}.tmp", $applied);
		};

		$number = pfb_unbound_py_flip_sentinel();

		$this->assertSame(6, $number);
		$this->assertTrue(pfb_unbound_py_wait_applied($number, 0, static fn (): bool => FALSE));
		$this->assertFalse(pfb_dnsbl_reload_markers_differ($GLOBALS['pfb']));
	}

	/** @return array<string, array{string}> */
	public static function kinds(): array
	{
		return ['a pipe' => ['a pipe'], 'a link' => ['a link'], 'a folder' => ['a folder'], 'too large' => ['too large']];
	}

	/** The reply is put in place while the query waits for it, as the module does. */
	private function query(?string $kind): ?array
	{
		$reply = "{$this->dir}/pfb_py_query.reply";
		$time = 0.0;
		$placed = FALSE;
		$now = function () use (&$time, &$placed, $reply, $kind): float {
			$request = json_decode((string) @file_get_contents("{$this->dir}/pfb_py_query"), TRUE);
			if (!$placed && is_array($request)) {
				$placed = TRUE;
				$text = (string) json_encode(['id' => $request['id'], 'blocked' => TRUE, 'b_type' => 'dataDB', 'group' => 'G', 'b_eval' => 'e',
					'feed' => 'F', 'p_type' => 'A', 'group_epoch' => '', 'group_owner' => 'DNSBL_G', 'group_origin' => 'custom']);
				if ($kind === NULL) {
					file_put_contents($reply, $text);
				} else {
					$this->put($reply, $kind, $text, 65536);
				}
			}
			return $time += 0.01;
		};
		return pfb_dnsbl_query('example.com', 'A', 0.2, $now);
	}

	public function testAPlainReplyIsTheAnswer(): void
	{
		$this->assertSame('G', $this->query(NULL)['group'] ?? NULL);
	}

	public function testAReplyWithASecondNameIsTheAnswer(): void
	{
		$this->assertSame('G', $this->query('a second name')['group'] ?? NULL);
	}

	#[DataProvider('kinds')]
	public function testAReplyThatIsNoPlainSmallFileIsNoAnswer(string $kind): void
	{
		$this->assertNull($this->query($kind));
	}

	/** The process list is asked for the PID the supervisor recorded. */
	public function testTheCommandLineIsThatOfTheRecordedPid(): void
	{
		file_put_contents($GLOBALS['pfb_test_ps_output'], "4242 the gateway\n9999 another\n");
		file_put_contents("{$this->dir}/pfb_dns_ready", "9999\n");
		$this->assertSame('the gateway', pfb_dns_proxy_running_command());

		foreach (["42a\n", ''] as $noPid) {
			file_put_contents("{$this->dir}/pid", $noPid);
			$this->assertSame('', pfb_dns_proxy_running_command());
		}
		file_put_contents($GLOBALS['pfb_test_ps_output'], '');
	}

	/** @return array<string, array{string}> */
	public static function notOwn(): array
	{
		return ['missing' => ['missing'], 'a pipe' => ['a pipe'], 'a link' => ['a link'], 'a folder' => ['a folder'], 'a second name' => ['a second name']];
	}

	/** The manifest counts only as this process's own file. */
	#[DataProvider('notOwn')]
	public function testAManifestThatIsNoOwnFileNamesNoLists(string $kind): void
	{
		$path = $GLOBALS['pfb']['unbound_py_sources'];
		$json = '{"version":1,"config":{},"feeds":[{"raw":"a.raw","feed":"A","group":"G","log_flag":"1"}]}';
		file_put_contents("{$this->dir}/a.raw", "example.com\n");
		file_put_contents($path, $json);
		$this->assertSame(["{$this->dir}/a.raw"], pfb_unbound_py_manifest_raw_paths($path));
		$this->assertIsInt(pfb_unbound_py_incoming_bytes($path));
		$this->assertTrue(pfb_unbound_python_sources_patch('user_unlock', ['a.example.com']));

		$this->put($path, $kind, $json);

		$this->assertSame([], pfb_unbound_py_manifest_raw_paths($path));
		$this->assertNull(pfb_unbound_py_incoming_bytes($path));
		$this->assertFalse(pfb_unbound_python_sources_patch('user_unlock', []));
		$this->assertFalse(pfb_unbound_py_gc(TRUE));
	}

	/** Without usable settings nobody can say which lists the module holds; without any it holds none of them. */
	#[DataProvider('notOwn')]
	public function testSettingsThatAreNoOwnFileNameNoLists(string $kind): void
	{
		$path = $GLOBALS['pfb']['unbound_py_conf'];
		file_put_contents($path, "[MAIN]\npython_hsts = on\n");
		$this->assertSame(["{$this->dir}/pfb_py_hsts.txt"], pfb_unbound_py_resident_files());

		$this->put($path, $kind, "[MAIN]\npython_hsts = on\n");

		$this->assertSame($kind === 'missing' ? [] : NULL, pfb_unbound_py_resident_files());
	}

	/** The module counts as loaded only by the Resolver's own configuration. */
	#[DataProvider('notOwn')]
	public function testAConfigurationThatIsNoOwnFileNamesNoModule(string $kind): void
	{
		$path = "{$this->dir}/unbound.conf";
		$conf = "server:\npython-script: pfb_unbound.py\n";
		file_put_contents($path, $conf);
		$this->assertTrue(pfb_unbound_py_module_wired());

		$this->put($path, $kind, $conf);

		$this->assertFalse(pfb_unbound_py_module_wired());
	}

	public function testAConfigurationOfAnotherOwnerNamesNoModule(): void
	{
		$this->assertTrue(stream_wrapper_register('pfbowner', OwnedFileStream::class));
		$GLOBALS['pfb']['dnsbldir'] = 'pfbowner://folder';
		try {
			OwnedFileStream::$uid = posix_geteuid();
			$this->assertTrue(pfb_unbound_py_module_wired());
			OwnedFileStream::$uid = posix_geteuid() + 1;
			$this->assertFalse(pfb_unbound_py_module_wired());
		} finally {
			$GLOBALS['pfb']['dnsbldir'] = $this->dir;
			stream_wrapper_unregister('pfbowner');
		}
	}

	/** The next load cannot be measured when a list it needs is no plain file. */
	public function testAListThatIsAPipeIsNotMeasured(): void
	{
		$sources = $GLOBALS['pfb']['unbound_py_sources'];
		file_put_contents($sources, '{"version":1,"config":{"top1m_enabled":true},"feeds":[]}');
		file_put_contents($GLOBALS['pfb']['unbound_py_top1m'], "example.com\n");
		$this->assertSame(PFB_UNBOUND_PY_BYTES_PER_ENTRY, pfb_unbound_py_incoming_bytes($sources));

		$this->put($GLOBALS['pfb']['unbound_py_top1m'], 'a pipe', "example.com\n");

		$this->assertNull(pfb_unbound_py_incoming_bytes($sources));
	}
}
