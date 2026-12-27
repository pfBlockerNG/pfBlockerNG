<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6004 -- the row of dnsbl.log that the DNSBL block page (`www/index.php`) shows.
 *
 * The page is top-level script code behind the DNSBL web server, so every test runs the real file in
 * a PHP process of its own, with its fixed paths pointed at a temp folder. The copy is put in a
 * namespace that has its own usleep(): it notes each wait instead of taking it, and can write a row
 * to the log at a chosen wait. No test measures time. The live page is covered by
 * `tests/smoke/ui/test_dnsbl_block_page.py`.
 */
#[CoversNothing]
final class DnsblBlockPageRowTest extends TestCase
{
	private const PAGE     = __DIR__ . '/../../src/usr/local/www/pfblockerng/www/index.php';
	private const TEMPLATE = __DIR__ . '/../../src/usr/local/www/pfblockerng/www/dnsbl_default.php';

	private const LOG_PATH    = '/var/log/pfblockerng/dnsbl.log';
	private const ACTIVE_PATH = '/usr/local/www/pfblockerng/www/dnsbl_active.php';
	private const INI_PATH    = '/var/unbound/pfb_unbound.ini';

	private const HOST   = 'ads.example.com';
	private const CLIENT = '192.0.2.10';
	private const OTHER  = '192.0.2.20';

	/** The longest a page may wait for its row, in microseconds. */
	private const LONGEST_WAIT = 250000;

	/** 2026-07-08 14:30:45 UTC */
	private const NOW = 1783521045;

	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb6004_' . bin2hex(random_bytes(4));
		mkdir($this->dir);
		touch("{$this->dir}/dnsbl.log");
		touch("{$this->dir}/waits");
		// The page may load pfSense's util.inc by name.
		file_put_contents("{$this->dir}/util.inc", '<?php');
		file_put_contents("{$this->dir}/active.php", '<?php echo "PAGE" . json_encode(array($ptype, $ts));');
		$this->resolverLogs(TRUE);
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: [] as $file) {
			unlink($file);
		}
		rmdir($this->dir);
	}

	/** Whether the resolver writes the rows (default), or the web server after it has answered. */
	private function resolverLogs(bool $on): void
	{
		file_put_contents("{$this->dir}/pfb_unbound.ini", "[MAIN]\npython_enable = on\npython_nolog\t= " . ($on ? 'off' : 'on') . "\n");
	}

	private static function row(string $client, string $group, string $host = self::HOST, string $time = '2026-07-08 14:30:15'): string
	{
		return "DNSBL-python,{$time},{$host},{$client},Python,DNSBL_VIP,{$group},{$host},Feed_{$group},+,A,UDP,,\n";
	}

	private function log(string ...$rows): void
	{
		file_put_contents("{$this->dir}/dnsbl.log", implode('', $rows));
	}

	/**
	 * Run the page for one request.
	 *
	 * @param array<string, string> $server       values of $_SERVER to change
	 * @param int                   $lateAt       the wait at which $lateRow is written (0: never)
	 * @param int                   $user         added to the user the page runs as
	 * @return array{out: string, waits: list<int>}
	 */
	private function request(array $server = [], int $lateAt = 0, string $lateRow = '', string $memory = '128M', int $user = 0): array
	{
		$server += [
			'HTTP_HOST'    => self::HOST,
			'REMOTE_ADDR'  => self::CLIENT,
			'REQUEST_URI'  => '/',
			'REQUEST_TIME' => (string) self::NOW,
		];
		$source = (string) file_get_contents(self::PAGE);
		$this->assertStringStartsWith("<?php\n", $source);
		$source = strtr(substr($source, 6), [
			self::LOG_PATH    => "{$this->dir}/dnsbl.log",
			self::ACTIVE_PATH => "{$this->dir}/active.php",
			self::INI_PATH    => "{$this->dir}/pfb_unbound.ini",
		]);
		$waits   = var_export("{$this->dir}/waits", TRUE);
		$log     = var_export("{$this->dir}/dnsbl.log", TRUE);
		$lateRow = var_export($lateRow, TRUE);
		$prelude = "<?php\nnamespace Pfb6004;\n"
			. "function usleep(int \$us): void {\n"
			. "	\\file_put_contents({$waits}, \"{\$us}\\n\", FILE_APPEND);\n"
			. "	if (\\count(\\file({$waits})) === {$lateAt}) { \\file_put_contents({$log}, {$lateRow}, FILE_APPEND); }\n"
			. "}\n"
			. "function is_ipaddrv4(\$ip): bool { return \\filter_var(\$ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== FALSE; }\n"
			. "function posix_geteuid(): int { return \\posix_geteuid() + {$user}; }\n"
			. "\\date_default_timezone_set('UTC');\n"
			. '$_SERVER = ' . var_export($server, TRUE) . " + \$_SERVER;\n";
		file_put_contents("{$this->dir}/page.php", $prelude . $source);

		$process = proc_open(
			[PHP_BINARY, '-d', "include_path={$this->dir}", '-d', "memory_limit={$memory}", '-d', 'display_errors=stderr', '-d', 'log_errors=0', "{$this->dir}/page.php"],
			[1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
			$pipes
		);
		$this->assertIsResource($process);
		$out = (string) stream_get_contents($pipes[1]);
		$err = (string) stream_get_contents($pipes[2]);
		$this->assertSame(0, proc_close($process), $err);
		$this->assertSame('', $err, 'the page must run without a PHP message');

		return ['out' => $out, 'waits' => array_map(intval(...), file("{$this->dir}/waits", FILE_IGNORE_NEW_LINES) ?: [])];
	}

	/** The type, group, evaluated domain and feed that the page hands to its template. */
	private function cells(array $result): array
	{
		$this->assertStringStartsWith('PAGE', $result['out'], 'the block page did not appear');
		[$ptype] = json_decode(substr($result['out'], 4), TRUE, 512, JSON_THROW_ON_ERROR);
		return [$ptype['type'], $ptype['group'], $ptype['evald'], $ptype['feed']];
	}

	private function assertNoDetails(array $result, string $message = ''): void
	{
		$this->assertSame(['Unknown', '-', '-', '-'], $this->cells($result), $message);
	}

	public function testThePageShowsTheRowOfTheClient(): void
	{
		$this->log(self::row(self::CLIENT, 'Mine'));
		$result = $this->request();
		$this->assertSame(['DNSBL_VIP', 'Mine', self::HOST, 'Feed_Mine'], $this->cells($result));
		$this->assertSame([], $result['waits'], 'a row that is there needs no wait');
	}

	public function testTheRowOfAnotherClientIsNotShown(): void
	{
		$this->log(self::row(self::OTHER, 'Theirs'));
		$this->assertNoDetails($this->request());
	}

	public function testANewerRowOfAnotherClientDoesNotReplaceTheOwnRow(): void
	{
		$this->log(self::row(self::CLIENT, 'Old'), self::row(self::CLIENT, 'Mine'), self::row(self::OTHER, 'Theirs'));
		$this->assertSame('Mine', $this->cells($this->request())[1]);
	}

	/** On a busy network many rows of other clients arrive between the query and the page. */
	public function testTheOwnRowIsFoundBeforeManyNewerRows(): void
	{
		$this->log(self::row(self::CLIENT, 'Mine'), str_repeat(self::row(self::OTHER, 'Theirs', 'other.example.com'), 200));
		$this->assertSame('Mine', $this->cells($this->request())[1]);
	}

	public function testAColumnWithACommaStaysOneColumn(): void
	{
		$this->log('DNSBL-python,2026-07-08 14:30:15,' . self::HOST . ',' . self::CLIENT . ",Python_CNAME,\"T,1\",\"G,2\",\"x,y.example\",\"F \"\"3\"\"\",+,A\n");
		$this->assertSame(['T,1', 'G,2', 'x,y.example', 'F &quot;3&quot;'], $this->cells($this->request()));
	}

	public function testEveryCellIsEncodedForThePage(): void
	{
		$this->log('DNSBL-python,2026-07-08 14:30:15,' . self::HOST . ',' . self::CLIENT . ",Python,<t>,<g>,<e>,<f>,+,A\n");
		$this->assertSame(['&lt;t&gt;', '&lt;g&gt;', '&lt;e&gt;', '&lt;f&gt;'], $this->cells($this->request()));
	}

	/** @return array<string, array{string, string}> host asked for, row that names it outside its domain column */
	public static function namesOutsideTheDomainColumn(): array
	{
		return [
			'part of a quoted name' => [self::HOST, 'DNSBL-python,2026-07-08 14:30:15,"a,' . self::HOST . ',b",' . self::CLIENT . ",Python,T,G,E,F,+,A\n"],
			'evaluated domain'      => [self::HOST, 'DNSBL-python,2026-07-08 14:30:15,alias.example.com,' . self::CLIENT . ',Python,T,G,' . self::HOST . ",F,+,A\n"],
			'word of another column' => ['Python', self::row(self::CLIENT, 'Mine')],
			'end of a longer name'  => ['example.com', self::row(self::CLIENT, 'Mine')],
			'similar name'          => [self::HOST, self::row(self::CLIENT, 'Mine', 'ads-example.com')],
		];
	}

	#[DataProvider('namesOutsideTheDomainColumn')]
	public function testOnlyTheDomainColumnIsCompared(string $host, string $row): void
	{
		$this->log($row);
		$this->assertNoDetails($this->request(['HTTP_HOST' => $host]));
	}

	/** @return array<string, array{string, string}> address of the request, address in the row */
	public static function formsOfOneAddress(): array
	{
		return [
			'IPv6'                          => ['2001:db8::a', '2001:db8::a'],
			'IPv6 written in full'          => ['2001:db8::a', '2001:0DB8:0:0:0:0:0:000A'],
			'IPv4-mapped request'           => ['::ffff:192.0.2.10', '192.0.2.10'],
			'IPv4-mapped row'               => ['192.0.2.10', '::ffff:192.0.2.10'],
			'IPv4-mapped in hex, both ways' => ['::ffff:c000:20a', '::FFFF:192.0.2.10'],
		];
	}

	#[DataProvider('formsOfOneAddress')]
	public function testEveryFormOfTheClientAddressIsTheSameClient(string $request, string $logged): void
	{
		$this->log(self::row($logged, 'Mine'));
		$this->assertSame('Mine', $this->cells($this->request(['REMOTE_ADDR' => $request]))[1]);
	}

	/** @return array<string, array{string, string}> address of the request, address in the row */
	public static function otherAddresses(): array
	{
		return [
			'another address family'   => ['192.0.2.10', '2001:db8::10'],
			'IPv4-compatible IPv6'     => ['192.0.2.10', '::192.0.2.10'],
			'start of a longer number' => ['192.0.2.1', '192.0.2.10'],
			'no address in the row'    => ['192.0.2.10', 'Unknown'],
			'no address in either'     => ['', ''],
		];
	}

	#[DataProvider('otherAddresses')]
	public function testAnotherAddressIsAnotherClient(string $request, string $logged): void
	{
		$this->log(self::row($logged, 'Theirs'));
		$this->assertNoDetails($this->request(['REMOTE_ADDR' => $request]));
	}

	/** @return array<string, array{string}> */
	public static function formsOfOneName(): array
	{
		return ['capitals' => ['ADS.Example.com'], 'port' => [self::HOST . ':80'], 'root dot' => [self::HOST . '.']];
	}

	#[DataProvider('formsOfOneName')]
	public function testTheNameIsComparedAsDnsComparesIt(string $host): void
	{
		$this->log(self::row(self::CLIENT, 'Mine'));
		$this->assertSame('Mine', $this->cells($this->request(['HTTP_HOST' => $host]))[1]);
	}

	public function testARowThatHoldsTheNameInCapitalsIsTheSameName(): void
	{
		$this->log(self::row(self::CLIENT, 'Mine', 'Ads.EXAMPLE.com'));
		$this->assertSame('Mine', $this->cells($this->request())[1]);
	}

	public function testARowOfAnEarlierDayIsNotShown(): void
	{
		$this->log(self::row(self::CLIENT, 'Yesterday', self::HOST, '2026-07-07 14:30:15'));
		$this->assertNoDetails($this->request());
	}

	public function testARowFromJustBeforeMidnightIsShownJustAfter(): void
	{
		$this->log(self::row(self::CLIENT, 'Mine', self::HOST, '2026-07-08 23:59:58'));
		$midnight = (string) strtotime('2026-07-09 00:00:03 UTC');
		$this->assertSame('Mine', $this->cells($this->request(['REQUEST_TIME' => $midnight]))[1]);
	}

	public function testRowsThatAreNotCompleteAreSkipped(): void
	{
		$short = 'DNSBL-python,2026-07-08 14:30:15,' . self::HOST . ',' . self::CLIENT . ",Python\n";
		$noFeed = 'DNSBL-python,2026-07-08 14:30:15,' . self::HOST . ',' . self::CLIENT . ",Python,T,G,E\n";
		$this->log(self::row(self::CLIENT, 'Mine'), $short, $noFeed, "\n", self::HOST . "\n");
		$this->assertSame('Mine', $this->cells($this->request())[1]);
	}

	public function testARowThatArrivesDuringTheWaitIsShown(): void
	{
		$this->log(self::row(self::OTHER, 'Theirs'));
		$result = $this->request([], 2, self::row(self::CLIENT, 'Mine'));
		$this->assertSame('Mine', $this->cells($result)[1]);
		$this->assertCount(2, $result['waits']);
	}

	public function testWithoutARowTheWaitIsShortAndThePageStaysAsItIs(): void
	{
		$this->log(self::row(self::OTHER, 'Theirs'));
		copy(self::TEMPLATE, "{$this->dir}/active.php");
		$result = $this->request();

		$this->assertGreaterThan(0, array_sum($result['waits']));
		$this->assertLessThanOrEqual(self::LONGEST_WAIT, array_sum($result['waits']));
		$this->assertStringContainsString('has been blocked by the Network Administrator', $result['out']);
		$this->assertSame(1, preg_match_all('#<td>Unknown</td>\s*<td>-</td>\s*<td>-</td>\s*<td>-</td>#', $result['out']));
		$this->assertStringNotContainsString('http-equiv="refresh"', $result['out'], 'no later row is due, so the page must not load itself again');
	}

	/** The web server writes its row after the answer: a wait cannot find it, the page's own reload does. */
	public function testWhenTheWebServerLogsThePageLoadsAgainInsteadOfWaiting(): void
	{
		$this->resolverLogs(FALSE);
		copy(self::TEMPLATE, "{$this->dir}/active.php");
		$first = $this->request();
		$this->assertSame([], $first['waits']);
		$this->assertStringContainsString('<meta http-equiv="refresh" content="1">', $first['out']);

		$this->log('DNSBL-Full,2026-07-08 14:30:46,' . self::HOST . ',' . self::CLIENT . ',Unknown | GET / HTTP/1.1 | curl/8,DNSBL,Mine,' . self::HOST . ",Feed_Mine,+\n");
		$second = $this->request();
		$this->assertStringContainsString('<td>Feed_Mine</td>', $second['out']);
		$this->assertStringNotContainsString('http-equiv="refresh"', $second['out']);
	}

	/** @return array<string, array{callable(string, string):mixed}> */
	public static function settingsThatAreNoOwnFile(): array
	{
		return [
			'a link'        => [static fn (string $file, string $name) => symlink($file, $name)],
			'a second name' => [static fn (string $file, string $name) => link($file, $name)],
			'a pipe'        => [static fn (string $file, string $name) => posix_mkfifo($name, 0600)],
		];
	}

	public function testSettingsOfAnotherOwnerAreNotRead(): void
	{
		$this->resolverLogs(FALSE);
		$this->assertSame([], $this->request()['waits'], 'before: the web server logs, so the page does not wait');

		$result = $this->request(user: 1);

		$this->assertNoDetails($result);
		$this->assertCount(4, $result['waits']);
	}

	/** The page then waits for its row, as it does without the settings. */
	#[DataProvider('settingsThatAreNoOwnFile')]
	public function testSettingsThatAreNoOwnFileAreNotRead(callable $make): void
	{
		$this->resolverLogs(FALSE);
		$this->assertSame([], $this->request()['waits'], 'before: the web server logs, so the page does not wait');
		$name = "{$this->dir}/pfb_unbound.ini";
		rename($name, "{$this->dir}/other.ini");
		$this->assertTrue($make("{$this->dir}/other.ini", $name));
		$pid = pcntl_fork();
		$this->assertNotSame(-1, $pid);
		if ($pid === 0) {
			pcntl_alarm(60);	// ends it also when the test run was stopped
			while (TRUE) {	// a helper holds the pipe open; the page is not expected to read it
				$fh = is_link($name) || is_file($name) ? FALSE : @fopen($name, 'w');
				if ($fh !== FALSE) {
					@fwrite($fh, "[MAIN]\npython_nolog = on\n");
					fclose($fh);
				}
				usleep(1000);
			}
		}

		try {
			$result = $this->request();
		} finally {
			posix_kill($pid, SIGKILL);
			pcntl_waitpid($pid, $status);
		}

		$this->assertNoDetails($result);
		$this->assertCount(4, $result['waits']);
	}

	public function testACommentedSettingDoesNotCount(): void
	{
		file_put_contents("{$this->dir}/pfb_unbound.ini", "[MAIN]\n; python_nolog = on\npython_nolog = off\n");
		$this->assertNoDetails($this->request());
	}

	public function testWithoutALogThePageAppears(): void
	{
		unlink("{$this->dir}/dnsbl.log");
		$this->assertNoDetails($this->request());
	}

	public function testWithoutTheResolverSettingsThePageAppears(): void
	{
		unlink("{$this->dir}/pfb_unbound.ini");
		$this->assertNoDetails($this->request());
	}

	/** @return array<string, array{string, string}> */
	public static function requestsThatShowNoRow(): array
	{
		return [
			'image'             => ['/pixel.gif', 'GIF89a'],
			'page with a query' => ['/?id=1', 'GIF89a'],
			'script'            => ['/ads.js', '<script'],
		];
	}

	#[DataProvider('requestsThatShowNoRow')]
	public function testImagesAndScriptsNeverWait(string $uri, string $start): void
	{
		$result = $this->request(['REQUEST_URI' => $uri]);
		$this->assertStringStartsWith($start, ltrim($result['out']));
		$this->assertSame([], $result['waits']);
	}

	public function testARequestForTheVipItselfNamesItAndDoesNotWait(): void
	{
		$result = $this->request(['HTTP_HOST' => '10.10.10.1']);
		$this->assertSame(['DNSBL VIP: 10.10.10.1', '-', '-', '-'], $this->cells($result));
		$this->assertSame([], $result['waits']);
	}

	/** Only the end of the log is read, also when it holds no line end. */
	public function testALargeLogIsNotReadWhole(): void
	{
		$handle = fopen("{$this->dir}/dnsbl.log", 'w');
		$this->assertIsResource($handle);
		ftruncate($handle, 64 * 1024 * 1024);
		fclose($handle);
		$this->assertNoDetails($this->request([], 0, '', '16M'));

		file_put_contents("{$this->dir}/dnsbl.log", "\n" . self::row(self::CLIENT, 'Mine'), FILE_APPEND);
		file_put_contents("{$this->dir}/waits", '');
		$this->assertSame('Mine', $this->cells($this->request([], 0, '', '16M'))[1]);
	}
}
