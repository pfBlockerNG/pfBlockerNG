<?php

declare(strict_types=1);

require_once __DIR__ . '/support/ProcessRunner.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4453: the Logs page reads, downloads and clears the files in Core's folders through Core's API (ListLogs, ReadLog,
 * ClearLog), never by opening them itself; the driver's own logs stay read in place. The page's real type table is built
 * from its source with a $pfb of test folders, and Core is answered through the pfb_core_call() seam, or, for a streamed
 * download, by support/CoreApiStandIn.php on a socket.
 */
final class LogCoreRoutingTest extends TestCase
{
	private const PFB = [
		'logdir' => '/var/log/pfblockerng', 'corelogdir' => '/var/log/pfblockerng/core', 'dbdir' => '/var/db/pfblockerng', 'origdir' => '/var/db/pfblockerng/original',
		'dnsdir' => '/var/db/pfblockerng/dnsbl', 'denydir' => '/var/db/pfblockerng/deny', 'permitdir' => '/var/db/pfblockerng/permit',
		'matchdir' => '/var/db/pfblockerng/match', 'matchgendir' => '/var/db/pfblockerng/match/generated',
		'nativedir' => '/var/db/pfblockerng/native', 'aliasdir' => '/var/db/aliastables', 'etdir' => '/var/db/pfblockerng/ET',
		'ccdir' => '/usr/local/share/pfb_core/geoip/cc', 'dnsbldir' => '/var/unbound',
		'blconfig' => ['blacklist_selected' => 'Shallalist', 'item' => [['title' => 'Shallalist']]],
	];

	/** @var list<array{0: string, 1: array}> */
	private array $calls = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/LogPageLoader.php';
		pfb_test_load_log_page_functions();
		if (!function_exists('pfb_log_test_types')) {
			$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_log.php');
			$start = strpos($src, '$pfb_logtypes = array(');
			$end = strpos($src, "\n/*\tFunction to validate");
			if ($start === FALSE || $end === FALSE || $end <= $start) {
				throw new RuntimeException('test bootstrap: the type table of pfblockerng_log.php was not found');
			}
			eval('function pfb_log_test_types(array $pfb): array { ' . substr($src, $start, $end - $start) . ' return $pfb_logtypes; }');
		}
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	/** Answer every Core call with $reply, recording the method and parameters. */
	private function answer(array $reply): void
	{
		$this->calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use ($reply): array {
			$this->calls[] = [$method, $params];
			return $reply;
		};
	}

	private static function error(int $status, string $code): array
	{
		return ['status' => $status, 'body' => ['error' => ['code' => $code, 'message' => 'no']], 'error' => NULL];
	}

	/** Issue #5276: Diagnostics: Tables controls access to other packages' URL Table aliases. */
	public function testAliasFilesRespectDiagnosticsTablesPrivilege(): void
	{
		$allowed = $GLOBALS['pfb_test_allowed_pages'] ?? NULL;
		try {
			foreach ([FALSE, TRUE] as $mayOpenTables) {
				$GLOBALS['pfb_test_allowed_pages'] = ['diag_tables.php' => $mayOpenTables];
				$types = pfb_log_test_types(self::PFB);
				$this->assertSame('/var/db/aliastables/', $types['aliaslogs']['logdir']);
				$files = ['pfB_Mine_v4.txt' => TRUE, 'Office_pfB_hosts.txt' => $mayOpenTables,
					'PFB_other.txt' => $mayOpenTables, 'pfB_Mine_v4.orig' => FALSE];
				foreach ($files as $file => $offered) {
					foreach (['load', 'download'] as $action) {
						$this->assertSame($offered, pfb_validate_filepath("/var/db/aliastables/{$file}", $types, $action), "{$action} {$file}");
					}
				}
			}
		} finally {
			$GLOBALS['pfb_test_allowed_pages'] = $allowed;
		}
	}

	public static function coreFiles(): array
	{
		return [
			// issue #4450: Core's logs are in its own folder, its main log, error log and extras log included
			'a log Core writes'          => ['/var/log/pfblockerng/core/dnsbl.log', 'load', ['type' => 'corelogs', 'name' => 'dnsbl.log']],
			'the MaxMind version'        => ['/var/log/pfblockerng/core/maxmind_ver', 'download', ['type' => 'corelogs', 'name' => 'maxmind_ver']],
			'a cleared Core log'         => ['/var/log/pfblockerng/core/py_error.log', 'clear', ['type' => 'corelogs', 'name' => 'py_error.log']],
			"Core's main log"            => ['/var/log/pfblockerng/core/pfblockerng.log', 'load', ['type' => 'corelogs', 'name' => 'pfblockerng.log']],
			"Core's error log"           => ['/var/log/pfblockerng/core/error.log', 'clear', ['type' => 'corelogs', 'name' => 'error.log']],
			"Core's extras log"          => ['/var/log/pfblockerng/core/extras.log', 'download', ['type' => 'corelogs', 'name' => 'extras.log']],
			'the block log'              => ['/var/log/pfblockerng/core/ip_block.log', 'load', ['type' => 'corelogs', 'name' => 'ip_block.log']],
			'the unified log'            => ['/var/log/pfblockerng/core/unified.log', 'clear', ['type' => 'corelogs', 'name' => 'unified.log']],
			'a masterfile'               => ['/var/db/pfblockerng/mastercat', 'load', ['type' => 'masterfiles', 'name' => 'mastercat']],
			'the TOP1M list beside it'   => ['/var/db/pfblockerng/pfbalexawhitelist.txt', 'clear', ['type' => 'top1m', 'name' => 'pfbalexawhitelist.txt']],
			'an original DNSBL download' => ['/var/db/pfblockerng/dnsbl/Ads.orig', 'load', ['type' => 'origdnslogs', 'name' => 'Ads.orig']],
			'a DNSBL build beside it'    => ['/var/db/pfblockerng/dnsbl/Ads.txt', 'download', ['type' => 'dnsbl', 'name' => 'Ads.txt']],
			'an original IP download'    => ['/var/db/pfblockerng/original/Abuse.raw', 'load', ['type' => 'originallogs', 'name' => 'Abuse.raw']],
			'a deny file'                => ['/var/db/pfblockerng/deny/Abuse_v4.txt', 'clear', ['type' => 'denylogs', 'name' => 'Abuse_v4.txt']],
			'a permit file'              => ['/var/db/pfblockerng/permit/Ok_v4.txt', 'load', ['type' => 'permitlogs', 'name' => 'Ok_v4.txt']],
			'a match file'               => ['/var/db/pfblockerng/match/M_v4.txt', 'load', ['type' => 'matchlogs', 'name' => 'M_v4.txt']],
			'a generated match file'     => ['/var/db/pfblockerng/match/generated/G.txt', 'load', ['type' => 'matchgenlogs', 'name' => 'G.txt']],
			'a native file'              => ['/var/db/pfblockerng/native/N.txt', 'load', ['type' => 'nativelogs', 'name' => 'N.txt']],
			'an ET IPRep file'           => ['/var/db/pfblockerng/ET/et.cat', 'download', ['type' => 'etiprep', 'name' => 'et.cat']],
			// Core offers every file in ET/, as it lists them: a name without a dot too
			'a dotless ET IPRep file'    => ['/var/db/pfblockerng/ET/iprepdata', 'load', ['type' => 'etiprep', 'name' => 'iprepdata']],
			'a GeoIP file'               => ['/usr/local/share/pfb_core/geoip/cc/Europe_v4.txt', 'load', ['type' => 'GeoIP', 'name' => 'Europe_v4.txt']],
			'a DNSBL category file'      => ['/var/db/pfblockerng/shallalist/ads.txt', 'load', ['type' => 'category', 'name' => 'ads.txt', 'folder' => 'shallalist']],
			// issue #4454: the PSL and the SafeSearch lists ship in Core's install, and Core reads them
			'the PSL'                    => ['/usr/local/pkg/pfblockerng/core/share/dnsbl_psl', 'load', ['type' => 'psl', 'name' => 'dnsbl_psl']],
			'a SafeSearch list'          => ['/usr/local/pkg/pfblockerng/core/share/pfb_dnsbl.safesearch.conf', 'download', ['type' => 'safesearch', 'name' => 'pfb_dnsbl.safesearch.conf']],
		];
	}

	#[DataProvider('coreFiles')]
	public function testAFileInCoresFoldersIsNamedToCoreByItsType(string $path, string $action, array $target): void
	{
		$types = pfb_log_test_types(self::PFB);
		$this->assertTrue(pfb_validate_filepath($path, $types, $action), 'the page offers the file for this action');
		$this->assertSame($target, pfb_log_core_target($path, $types, $action));
	}

	public static function driverFiles(): array
	{
		return [
			'a log the driver writes' => ['/var/log/pfblockerng/pfblockerng.log', 'clear'],
			"the driver's error log"  => ['/var/log/pfblockerng/error.log', 'load'],
			"the driver's extras log" => ['/var/log/pfblockerng/extras.log', 'clear'],
			'an alias file'           => ['/var/db/aliastables/pfB_Abuse_v4.txt', 'download'],
		];
	}

	/** issue #1649, #4454: no type of the page offers the package's own folder, so its source is never loaded, downloaded or cleared. */
	public function testThePackageSourceIsOfferedForNoAction(): void
	{
		$types = pfb_log_test_types(self::PFB);
		foreach (['load', 'download', 'clear'] as $action) {
			$this->assertFalse(pfb_validate_filepath('/usr/local/pkg/pfblockerng/pfblockerng.inc', $types, $action), $action);
		}
	}

	#[DataProvider('driverFiles')]
	public function testADriverFileStaysTheDrivers(string $path, string $action): void
	{
		$types = pfb_log_test_types(self::PFB);
		$this->assertTrue(pfb_validate_filepath($path, $types, $action), 'the page offers the file for this action');
		$this->assertNull(pfb_log_core_target($path, $types, $action));
	}

	/** issue #4450: a log Core wrote in the package's folder before it had its own is no longer offered there. */
	public function testCoresLogsAreNoLongerOfferedInThePackagesFolder(): void
	{
		$types = pfb_log_test_types(self::PFB);
		foreach (['dnsbl.log', 'dns_reply.log', 'py_error.log', 'dnsbl_parsed_error.log', 'ip_parsed_error.log', 'maxmind_ver'] as $name) {
			$this->assertFalse(pfb_validate_filepath("/var/log/pfblockerng/{$name}", $types, 'load'), "{$name} in the package's folder");
		}
	}

	public function testATypesFilesAreListedByCore(): void
	{
		$types = pfb_log_test_types(self::PFB);
		$this->answer(['status' => 200, 'body' => ['files' => ['a.txt', 'b.txt']], 'error' => NULL]);
		$this->assertSame(['a.txt', 'b.txt'], pfb_log_core_list($types['denylogs']));
		$this->assertSame([['ListLogs', ['type' => 'denylogs']]], $this->calls);

		$this->answer(['status' => 200, 'body' => ['files' => ['ads.txt']], 'error' => NULL]);
		$this->assertSame(['ads.txt'], pfb_log_core_list($types['Shallalistlogs']));
		$this->assertSame([['ListLogs', ['type' => 'category', 'folder' => 'shallalist']]], $this->calls);
	}

	/** A type Core does not answer for, or refuses, is unknown (NULL), so the page can say so; an empty folder lists nothing. */
	public function testATypeCoreCannotListIsUnknownNotEmpty(): void
	{
		$types = pfb_log_test_types(self::PFB);
		$this->answer(['status' => 0, 'body' => NULL, 'error' => 'down']);
		$this->assertNull(pfb_log_core_list($types['denylogs']), 'Core did not answer');
		$this->answer(['status' => 400, 'body' => ['code' => 'invalid_argument'], 'error' => NULL]);
		$this->assertNull(pfb_log_core_list($types['dnsbl_psl']), 'Core refused the type, as it does without its share');
		$this->answer(['status' => 200, 'body' => ['files' => []], 'error' => NULL]);
		$this->assertSame([], pfb_log_core_list($types['denylogs']), 'an empty folder');
	}

	public function testALoadAsksForTheLast10000LinesAndReportsTheTotal(): void
	{
		$this->answer(['status' => 200, 'body' => ['data' => base64_encode("a\nb\n"), 'lines' => 2], 'error' => NULL]);
		$this->assertSame('|0|File successfully loaded: Total Lines: 2|' . base64_encode("a\nb\n") . '|',
			pfb_log_core_load(['type' => 'denylogs', 'name' => 'A.txt']));
		$this->assertSame([['ReadLog', ['type' => 'denylogs', 'name' => 'A.txt', 'tail' => 10000]]], $this->calls);
	}

	public function testALoadOfALongerFileSaysOnlyTheLastLinesAreShown(): void
	{
		$tail = str_repeat("z\n", 10000);
		$this->answer(['status' => 200, 'body' => ['data' => base64_encode($tail), 'lines' => 10001], 'error' => NULL]);
		$this->assertSame('|0|File successfully loaded: Total Lines: 10001 [ Displaying last 10000 lines only ]|' . base64_encode($tail) . '|',
			pfb_log_core_load(['type' => 'corelogs', 'name' => 'dnsbl.log']));
	}

	public function testALoadOfLongLinesSaysHowManyAreShown(): void
	{
		// Core bounds a preview at 8 MiB, so a file of long lines comes back with fewer than 10000 of them
		$this->answer(['status' => 200, 'body' => ['data' => base64_encode("y\nz\n"), 'lines' => 5000], 'error' => NULL]);
		$this->assertSame('|0|File successfully loaded: Total Lines: 5000 [ Displaying last 2 lines only ]|' . base64_encode("y\nz\n") . '|',
			pfb_log_core_load(['type' => 'originallogs', 'name' => 'big.raw']));
	}

	public function testALoadCountsAnUnterminatedLastLine(): void
	{
		$this->answer(['status' => 200, 'body' => ['data' => base64_encode("y\nz"), 'lines' => 5000], 'error' => NULL]);
		$this->assertSame('|0|File successfully loaded: Total Lines: 5000 [ Displaying last 2 lines only ]|' . base64_encode("y\nz") . '|',
			pfb_log_core_load(['type' => 'originallogs', 'name' => 'big.raw']));
	}

	public function testALoadOfALineLongerThanAPreviewSaysNoneIsShown(): void
	{
		$this->answer(['status' => 200, 'body' => ['data' => '', 'lines' => 1], 'error' => NULL]);
		$this->assertSame('|0|File successfully loaded: Total Lines: 1 [ Displaying last 0 lines only ]||',
			pfb_log_core_load(['type' => 'originallogs', 'name' => 'big.raw']));
	}

	public function testALoadOfAnEmptyFileShowsNoLines(): void
	{
		$this->answer(['status' => 200, 'body' => ['data' => NULL, 'lines' => 0], 'error' => NULL]);
		$this->assertSame('|0|File successfully loaded: Total Lines: 0|IA==|', pfb_log_core_load(['type' => 'corelogs', 'name' => 'dnsbl.log']));
	}

	public static function loadFailures(): array
	{
		return [
			'no such file'       => [self::error(404, 'not_found'), '|1|Log file does not exist|IA==|'],
			'a file not offered' => [self::error(400, 'invalid_argument'), '|3|Invalid filename/path|IA==|'],
			'a read failure'     => [self::error(503, 'unavailable'), '|2|Failed to read log file|IA==|'],
			'Core not answering' => [['status' => 0, 'body' => NULL, 'error' => 'down'], '|2|Failed to read log file|IA==|'],
		];
	}

	#[DataProvider('loadFailures')]
	public function testALoadCoreRefusesAnswersInThePagesConvention(array $reply, string $expected): void
	{
		$this->answer($reply);
		$this->assertSame($expected, pfb_log_core_load(['type' => 'corelogs', 'name' => 'dnsbl.log']));
	}

	public function testAClearIsAskedOfCoreWithARequestId(): void
	{
		$this->answer(['status' => 200, 'body' => ['cleared' => TRUE], 'error' => NULL]);
		$this->assertTrue(pfb_log_core_clear(['type' => 'corelogs', 'name' => 'py_error.log']));
		$this->assertCount(1, $this->calls);
		[$method, $params] = $this->calls[0];
		$this->assertSame('ClearLog', $method);
		$this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/D', $params['requestId'] ?? '');
		unset($params['requestId']);
		$this->assertSame(['type' => 'corelogs', 'name' => 'py_error.log'], $params);

		$this->answer(self::error(503, 'unavailable'));
		$this->assertFalse(pfb_log_core_clear(['type' => 'corelogs', 'name' => 'py_error.log']));
	}

	public function testTheWidgetsMaxMindVersionIsReadThroughCore(): void
	{
		$pfb = $GLOBALS['pfb'];
		$GLOBALS['pfb']['geoip_provider'] = 'maxmind';
		$this->answer(['status' => 200, 'body' => ['data' => base64_encode("MaxMind GeoLite2 Date/Time Stamp\nLast-Modified: 2026-03-04 09:05:03\n"),
			'lines' => 2], 'error' => NULL]);
		$this->assertSame('MaxMind: Last-Modified: 2026-03-04 09:05:03', pfb_maxmind_version());
		$this->assertSame([['ReadLog', ['type' => 'corelogs', 'name' => 'maxmind_ver', 'tail' => 100]]], $this->calls);

		$this->answer(self::error(404, 'not_found'));
		$this->assertSame('MaxMind: ', pfb_maxmind_version());
		$GLOBALS['pfb']['geoip_provider'] = 'ipinfo';
		$this->answer(self::error(404, 'not_found'));
		$chosen = pfb_maxmind_version();
		$GLOBALS['pfb']['geoip_provider'] = 'ip2location';
		$this->answer(self::error(404, 'not_found'));
		$other = pfb_maxmind_version();
		$GLOBALS['pfb'] = $pfb;
		$this->assertSame('IP2Location: ', $other);
		$this->assertSame('IPinfo: ', $chosen, 'no database was read yet: the chosen source');

		// issue #291: the provider of the database read last, whichever is chosen now
		$this->answer(['status' => 200, 'body' => ['data' => base64_encode("IPinfo Lite Date/Time Stamp\nLast-Modified: 2026-12-27 02:00:00\n"), 'lines' => 2], 'error' => NULL]);
		$this->assertSame('IPinfo: Last-Modified: 2026-12-27 02:00:00', pfb_maxmind_version());
		$this->answer(['status' => 200, 'body' => ['data' => base64_encode("IP2Location LITE Date/Time Stamp\nLast-Modified: 2026-12-14 23:53:14\n"), 'lines' => 2], 'error' => NULL]);
		$this->assertSame('IP2Location: Last-Modified: 2026-12-14 23:53:14', pfb_maxmind_version());
	}

	/**
	 * Serve $script on a fresh socket while pfb_core_send_body() streams ReadLog's whole file.
	 *
	 * @return array{0: ?string, 1: list<?int>, 2: string} what it returned, the lengths its start was called with, what it printed
	 */
	private function send(array $script, int $timeout = 30): array
	{
		$dir = sys_get_temp_dir() . '/pfbsend' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir($dir, 0700));
		try {
			file_put_contents("{$dir}/script.json", json_encode($script));
			$started = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreApiStandIn.php', "{$dir}/api.sock", "{$dir}/requests",
				'script', "{$dir}/script.json"]);
			pfb_test_await_ready($started);
			$starts = [];
			ob_start();
			try {
				$result = pfb_core_send_body('ReadLog', ['type' => 'masterfiles', 'name' => 'masterfile', 'tail' => 0],
					static function (?int $length) use (&$starts): void { $starts[] = $length; }, "{$dir}/api.sock", $timeout);
			} finally {
				$out = (string) ob_get_clean();
			}
			$run = pfb_test_finish_process($started, 30.0);
			$this->assertSame(0, $run['exit'], "the stand-in did not serve its whole script: {$run['stderr']}");
			$request = json_decode((string) file_get_contents("{$dir}/requests"), TRUE);
			$this->assertSame(['path' => '/v1/ReadLog', 'params' => ['type' => 'masterfiles', 'name' => 'masterfile', 'tail' => 0]], $request);
			return [$result, $starts, $out];
		} finally {
			rmdir_recursive($dir);
		}
	}

	public function testADownloadStreamsCoresBodyAfterStartingTheReply(): void
	{
		[$result, $starts, $out] = $this->send([['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => "1.1.1.1\n2.2.2.2\n"]]);
		$this->assertNull($result);
		$this->assertSame([16], $starts, 'the reply starts once, with Core\'s length');
		$this->assertSame("1.1.1.1\n2.2.2.2\n", $out);
	}

	public function testADownloadCoreRefusesStartsNothingAndNamesTheCode(): void
	{
		[$result, $starts, $out] = $this->send([['status' => 404, 'type' => 'application/json',
			'body' => json_encode(['error' => ['code' => 'not_found', 'message' => 'no such file']])]]);
		$this->assertSame('not_found', $result);
		$this->assertSame([], $starts);
		$this->assertSame('', $out, 'nothing of the error reaches the download');
	}

	public function testADownloadThatKeepsMovingOutlastsItsTimeout(): void
	{
		$body = "192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n";
		// four lines 0.8 s apart: 3.2 s in all, past the 2 s timeout, but never stalled for it
		[$result, , $out] = $this->send([['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => $body, 'drip' => 0.8]], 2);
		$this->assertNull($result);
		$this->assertSame($body, $out);
	}

	public function testADownloadThatStallsIsCutOff(): void
	{
		[$result, , $out] = $this->send([['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => "192.0.2.1\n", 'length' => 100,
			'stall' => TRUE]], 1);
		$this->assertSame('unreachable', $result);
		$this->assertSame("192.0.2.1\n", $out);
	}

	public static function downloadReplies(): array
	{
		$text = 'text/plain; charset=utf-8';
		$json = 'application/json';
		return [
			'a body cut short'          => [['status' => 200, 'type' => $text, 'body' => 'abc', 'length' => 100], 'unreachable', [100], 'abc'],
			'an empty body'             => [['status' => 200, 'type' => $text, 'body' => ''], NULL, [0], ''],
			'an empty body, unframed'   => [['status' => 200, 'type' => $text, 'body' => '', 'close' => TRUE], NULL, [NULL], ''],
			'an interim block first'    => [['status' => 200, 'type' => $text, 'body' => 'hi', 'interim' => TRUE], NULL, [2], 'hi'],
			'a 200 that is not text'    => [['status' => 200, 'type' => $json, 'body' => '{}'], 'malformed', [], ''],
			'an error over 64 KiB'      => [['status' => 503, 'type' => $json, 'body' => str_repeat('x', 70000)], 'unreachable', [], ''],
		];
	}

	#[DataProvider('downloadReplies')]
	public function testADownloadStartsOnlyForAWholePlainTextBody(array $reply, ?string $result, array $starts, string $out): void
	{
		$this->assertSame([$result, $starts, $out], $this->send([$reply]));
	}

	/**
	 * Serve $script on a fresh socket, made the Core socket, while $call runs with its output captured.
	 *
	 * @return array{0: mixed, 1: string} what $call returned, then what it printed
	 */
	private function serve(array $script, callable $call): array
	{
		global $pfb;
		$dir = sys_get_temp_dir() . '/pfbserve' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir($dir, 0700));
		$saved = $pfb['core_socket'] ?? NULL;
		try {
			file_put_contents("{$dir}/script.json", json_encode($script));
			$started = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreApiStandIn.php', "{$dir}/api.sock", "{$dir}/requests",
				'script', "{$dir}/script.json"]);
			pfb_test_await_ready($started);
			$pfb['core_socket'] = "{$dir}/api.sock";
			ob_start();
			try {
				$result = $call();
			} finally {
				$out = (string) ob_get_clean();
			}
			$run = pfb_test_finish_process($started, 30.0);
			$this->assertSame(0, $run['exit'], "the stand-in did not serve its whole script: {$run['stderr']}");
			return [$result, $out];
		} finally {
			$pfb['core_socket'] = $saved;
			rmdir_recursive($dir);
		}
	}

	public function testTheReplyStartsBeforeAnyBodyByteIsPrinted(): void
	{
		$printed = [];
		[, $out] = $this->serve([['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => "192.0.2.1\n"]],
			static function () use (&$printed): ?string {
				return pfb_core_send_body('ReadLog', ['type' => 'denylogs', 'name' => 'a.txt', 'tail' => 0],
					static function () use (&$printed): void { $printed[] = ob_get_length(); });
			});
		$this->assertSame([0], $printed, 'the headers go out before the body');
		$this->assertSame("192.0.2.1\n", $out);
	}

	public function testAPageDownloadThatStartedEndsThePageEvenCutShort(): void
	{
		[$started, $out] = $this->serve([['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => 'abc', 'length' => 100]],
			static fn () => pfb_log_core_download(['type' => 'denylogs', 'name' => 'a.txt'], '/var/db/pfblockerng/deny/a.txt'));
		$this->assertTrue($started, 'a reply cut short has started the download: the page must not follow it');
		$this->assertSame('abc', $out);
	}

	public function testAPageDownloadCoreRefusesLeavesThePageToAnswer(): void
	{
		[$started, $out] = $this->serve([['status' => 404, 'type' => 'application/json',
			'body' => json_encode(['error' => ['code' => 'not_found', 'message' => 'no such file']])]],
			static fn () => pfb_log_core_download(['type' => 'denylogs', 'name' => 'a.txt'], '/var/db/pfblockerng/deny/a.txt'));
		$this->assertFalse($started);
		$this->assertSame('', $out);
	}

	/** issue #4725: the Alerts and Reports pages read Core's logs from a private copy Core sends, made once for a page load. */
	public function testAPageReadsALogFromOnePrivateCopy(): void
	{
		[[$copy, $again, $error]] = $this->serve([['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => "a\nb\n"]], static function (): array {
			$error = 'unset';
			$path = '/var/log/pfblockerng/core/' . bin2hex(random_bytes(4)) . '.log';
			return [pfb_core_log($path, $error), pfb_core_log($path), $error];
		});
		$this->assertSame("a\nb\n", file_get_contents($copy));
		$this->assertSame(0600, fileperms($copy) & 0777, 'a log names the hosts of the network: nobody else reads it');
		$this->assertSame($copy, $again, 'the second read asks Core for nothing');
		$this->assertNull($error);
	}

	public static function logsNotRead(): array
	{
		$refuse = static fn (int $status, string $code): array => ['status' => $status, 'type' => 'application/json',
			'body' => json_encode(['error' => ['code' => $code, 'message' => 'no']])];
		return [
			'no event was logged yet'  => [$refuse(404, 'not_found'), NULL],
			'Core cannot serve it'     => [$refuse(503, 'unavailable'), 'unavailable'],
			'a log cut short'          => [['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => 'abc', 'length' => 100], 'unreachable'],
		];
	}

	/** A page that shows no events says why, unless there are none. */
	#[DataProvider('logsNotRead')]
	public function testALogThatCannotBeReadIsToldFromOneThatIsNotThere(array $reply, ?string $why): void
	{
		$before = glob(sys_get_temp_dir() . '/pfb-log-*');
		[[$copy, $error]] = $this->serve([$reply], static function (): array {
			return [pfb_core_log('/var/log/pfblockerng/core/' . bin2hex(random_bytes(4)) . '.log', $error), $error];
		});
		$this->assertSame('', $copy);
		$this->assertSame($why === NULL ? NULL : "This log could not be read ({$why})", $error);
		$this->assertSame($before, glob(sys_get_temp_dir() . '/pfb-log-*'), 'no copy is left');
	}

	/** A full temporary folder is no fault of Core's, and writes no PHP notice for each try. */
	public function testACopyThatFindsNoRoomIsToldAsThat(): void
	{
		if (PHP_OS_FAMILY !== 'Linux' || !is_writable('/dev/full')) {
			$this->markTestSkipped('needs /dev/full, which only Linux has');
		}
		[$result] = $this->serve([['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => str_repeat("192.0.2.1\n", 4096)]],
			static fn (): ?string => pfb_core_send_body('ReadLog', ['type' => 'corelogs', 'name' => 'ip_block.log', 'tail' => 0],
				static function (): void {}, to: fopen('/dev/full', 'wb')));
		$this->assertSame('no space for a temporary copy', $result);
	}
}
