<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/HttpFixtureReadiness.php';

/**
 * One deadline bounds a whole feed download: every retry and every redirect hop
 * spends the same budget, so a server that answers slowly on each transfer can no
 * longer hold the update pass for (hops x retries x per-transfer timeout).
 *
 * Drives the REAL pfb_download() against a local `php -S` server. Time is a
 * controlled clock, never the wall clock: $GLOBALS['pfb']['download_clock'] is the
 * production test seam, and here each request the server receives costs a fixed
 * number of virtual seconds. The budget is the production 900 s.
 *
 * R rows fail without the deadline and pass with it; C rows are controls.
 */
#[CoversFunction('pfb_download')]
final class DownloadDeadlineTest extends TestCase
{
	private const FULL_BODY = 'DEADLINE-FEED-BODY-0123456789';
	private const FEED_HOST = 'deadline-feed.example';

	/** @var resource|null the php -S server process */
	private $server = null;

	private string $workdir = '';
	private int $port = 0;

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var array<string,mixed> saved fixture globals (absent key = was unset) */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		if (!extension_loaded('curl')) {
			$this->markTestSkipped('curl extension not available');
		}
		$workdir = tempnam(sys_get_temp_dir(), 'pfbdl');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map'] as $g) {
			if (array_key_exists($g, $GLOBALS)) {
				$this->savedGlobals[$g] = $GLOBALS[$g];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		// The fixture listens on loopback; the allowlist admits it, and the public
		// address keeps the host from being classified self-hosted (localfile path).
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode('127.0.0.1'));
		$GLOBALS['pfb_test_resolve_map'] = [
			self::FEED_HOST . '.' => [
				['type' => 'A', 'data' => '127.0.0.1'],
				['type' => 'A', 'data' => '203.0.113.31'],
			],
			'localhost.' => [
				['type' => 'A', 'data' => '127.0.0.1'],
				['type' => 'A', 'data' => '203.0.113.32'],
			],
		];

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'curl_retry_sleep', 'download_clock'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']              = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']           = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']             = 'now';
		$GLOBALS['pfb']['curl_retry_sleep'] = 0;

		$this->startServer();
	}

	protected function tearDown(): void
	{
		if (is_resource($this->server)) {
			proc_terminate($this->server);
			proc_close($this->server);
		}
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
		$this->savedGlobals = [];
		if ($this->workdir !== '' && is_dir($this->workdir)) {
			foreach ((array) glob("{$this->workdir}/*") as $f) {
				@unlink((string) $f);
			}
			rmdir($this->workdir);
		}
	}

	/**
	 * Routes (every non-readiness request is appended to the request log):
	 *  /short      Content-Length 10, sends 'ab', closes -> cURL 18 on every attempt
	 *  /chain/N    302 -> /chain/N+1 while N < 5; /chain/5 is a complete 200
	 *  /slow       a complete 200 sent only after the server has waited 8 s
	 *  /busy-once  503 on its first request, then a complete 200
	 *  /limit-once 429 on its first request, then a complete 200
	 *  /busy       503 on every request
	 *  /busy-moved-once  503 with a Location and an ETag on its first request, then 304 with neither
	 *  /busy-tagged-once 503 with an ETag on its first request, then a complete 200 with none
	 */
	private function startServer(): void
	{
		$router = "{$this->workdir}/router.php";
		$routerSrc = <<<'PHP'
<?php
$uri = $_SERVER['REQUEST_URI'] ?? '';
if ($uri === '/__pfb_ready') {
	echo getenv('READY_TOKEN');
	return;
}
file_put_contents(getenv('REQ_LOG'), $uri . PHP_EOL, FILE_APPEND);
header('Content-Type: text/plain');
if ($uri === '/short') {
	header('Content-Length: 10');
	echo 'ab';
	flush();
	exit;
}
if ($uri === '/slow') {
	sleep(8);
}
$seen = count(array_keys(file(getenv('REQ_LOG'), FILE_IGNORE_NEW_LINES), $uri, TRUE));
if ($uri === '/busy' || ($uri === '/busy-once' && $seen === 1)) {
	http_response_code(503);
	echo 'BUSY';
	return;
}
if ($uri === '/limit-once' && $seen === 1) {
	http_response_code(429);
	echo 'SLOW DOWN';
	return;
}
if ($uri === '/busy-moved-once' || $uri === '/busy-tagged-once') {
	if ($seen === 1) {
		header('ETag: "err-503"');
		if ($uri === '/busy-moved-once') {
			header('Location: /moved', TRUE, 503);
		}
		http_response_code(503);
		echo 'BUSY';
		return;
	}
	if ($uri === '/busy-moved-once') {
		http_response_code(304);
		return;
	}
}
if (preg_match('#^/chain/(\d)$#', $uri, $m) === 1 && (int) $m[1] < 5) {
	http_response_code(302);
	header('Location: /chain/' . ((int) $m[1] + 1));
	echo 'REDIRECT-BODY';
	return;
}
$full = (string) getenv('FULL_BODY');
header('Content-Length: ' . (string) strlen($full));
echo $full;
PHP;
		$this->assertNotFalse(file_put_contents($router, $routerSrc));

		$failures = [];
		for ($try = 0; $try < 10; $try++) {
			$nonce  = bin2hex(random_bytes(16));
			$stderr = "{$this->workdir}/server-{$try}-{$nonce}.stderr";
			$proc   = proc_open(
				['php', '-S', '127.0.0.1:0', $router],
				[1 => ['file', '/dev/null', 'w'], 2 => ['file', $stderr, 'w']],
				$pipes,
				$this->workdir,
				[
					'REQ_LOG'     => "{$this->workdir}/requests.log",
					'FULL_BODY'   => self::FULL_BODY,
					'READY_TOKEN' => $nonce,
					'PATH'        => (string) getenv('PATH'),
				]
			);
			if (!is_resource($proc)) {
				$failures[] = 'proc_open failed';
				continue;
			}
			$port = pfb_test_http_fixture_port($stderr);
			for ($i = 0; $i < 40; $i++) {
				if (pfb_test_http_fixture_event_received($port, $nonce)) {
					$this->server = $proc;
					$this->port = $port;
					return;
				}
				usleep(50000);
			}
			proc_terminate($proc);
			proc_close($proc);
			$failures[] = "port {$port}: " . trim((string) @file_get_contents($stderr));
		}
		$this->fail('could not start the php -S fixture server; ' . implode(' | ', $failures));
	}

	/** @return list<string> the URIs the fixture server received, in order */
	private function requests(): array
	{
		$lines = @file("{$this->workdir}/requests.log", FILE_IGNORE_NEW_LINES);
		return $lines === FALSE ? [] : $lines;
	}

	/**
	 * The budget starts at the real clock, and every later reading jumps $spentSeconds ahead
	 * of it: the first transfer starts with (900 - $spentSeconds) s of real time left.
	 */
	private function budgetAlreadySpent(float $spentSeconds): void
	{
		$first = TRUE;
		$GLOBALS['pfb']['download_clock'] = function () use (&$first, $spentSeconds): int {
			$now = hrtime(TRUE);
			if ($first) {
				$first = FALSE;
				return $now;
			}
			return $now + (int) ($spentSeconds * 1000000000);
		};
	}

	/** Every request the server has received so far costs $seconds of virtual time. */
	private function eachRequestCosts(int $seconds): void
	{
		$GLOBALS['pfb']['download_clock'] = fn (): int => count($this->requests()) * $seconds * 1000000000;
	}

	private function logText(): string
	{
		return (string) @file_get_contents((string) $GLOBALS['pfb']['log']);
	}

	private function fetch(string $route, string $host = self::FEED_HOST, string $type = ''): PfbDownloadResult
	{
		return pfb_download(new PfbDownloadRequest(
			listUrl: "http://{$host}:{$this->port}{$route}",
			downloadPath: "{$this->workdir}/feed",
			flex: FALSE,
			header: 'DeadlineFeed',
			format: '',
			logType: 1,
			timeout: 30,
			type: $type,
		));
	}

	private function assertRefusedOnDeadline(PfbDownloadResult $result): void
	{
		$this->assertFalse($result->success, 'a download that ran out of budget must fail; log was: ' . $this->logText());
		$this->assertFileDoesNotExist("{$this->workdir}/feed.raw", 'no partial body may be left on disk');
		$this->assertMatchesRegularExpression('#stage=fetch reason=deadline detected=budget=900s #', $this->logText(),
			'the refusal must name the deadline and its configured budget; log was: ' . $this->logText());
	}

	/**
	 * R1. Given a feed whose every attempt fails fast and costs 500 s, when it is
	 * downloaded, then the second attempt starts with 400 s left and the third is
	 * never made: retries continue only while budget remains.
	 */
	public function test_R1_retries_stop_when_the_budget_is_spent(): void
	{
		$this->eachRequestCosts(500);

		$result = $this->fetch('/short');

		$this->assertSame(['/short', '/short'], $this->requests(), 'only the attempts that started inside the budget may be made');
		$this->assertRefusedOnDeadline($result);
	}

	/**
	 * R2. Given a redirect chain of six transfers where each costs 300 s, then the
	 * hops share the one budget: three transfers fit, and the fourth, at exactly
	 * 0 s left, is refused rather than started with no limit.
	 */
	public function test_R2_redirect_hops_share_the_budget_and_zero_left_is_refused(): void
	{
		$this->eachRequestCosts(300);

		$result = $this->fetch('/chain/0');

		$this->assertSame(['/chain/0', '/chain/1', '/chain/2'], $this->requests(),
			'hops after the budget is spent must not be requested');
		$this->assertRefusedOnDeadline($result);
	}

	/**
	 * R3. Given the feed-host filter off (libcurl follows redirects itself), then the
	 * retry loop is held to the same budget.
	 */
	public function test_R3_filter_off_retries_share_the_budget(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$this->eachRequestCosts(500);

		$result = $this->fetch('/short', 'localhost');

		$this->assertSame(['/short', '/short'], $this->requests(), 'only the attempts that started inside the budget may be made');
		$this->assertRefusedOnDeadline($result);
	}

	/**
	 * R5. Given a feed whose server answers only after 8 s, and a download with 3 s of
	 * budget left when its first transfer starts, then the transfer in flight is cut by
	 * cURL's timeout (error 28) instead of running to the configured 30 s, and the
	 * download is refused on the deadline. Without the cap the transfer would wait for
	 * the answer and the download would succeed.
	 */
	public function test_R5_a_transfer_in_flight_is_cut_when_the_budget_runs_out(): void
	{
		$this->budgetAlreadySpent(897.0);

		$result = $this->fetch('/slow');

		$this->assertStringContainsString('cURL Error: 28', $this->logText(),
			'the transfer must be cut by its timeout; log was: ' . $this->logText());
		$this->assertRefusedOnDeadline($result);
	}

	/**
	 * R6. Given three fast-failing attempts that cost 300 s each, then the third ends with
	 * no budget left. No retry follows the last attempt, so neither a wait nor the deadline
	 * applies to it: the refusal names the cURL failure, and no retry is announced.
	 */
	public function test_R6_the_last_attempt_is_refused_as_a_curl_failure_not_on_the_deadline(): void
	{
		$this->eachRequestCosts(300);

		$result = $this->fetch('/short');

		$this->assertSame(['/short', '/short', '/short'], $this->requests());
		$this->assertFalse($result->success);
		$this->assertStringContainsString('stage=fetch reason=curl_incomplete', $this->logText(),
			'the last attempt failed in cURL; log was: ' . $this->logText());
		$this->assertStringNotContainsString('reason=deadline', $this->logText());
		$this->assertStringNotContainsString('Retry [3]', $this->logText(), 'no retry follows the third attempt');
	}

	/**
	 * R9. Given a server that answers 503 once and then the feed, with budget to spare, then
	 * the 503 is a fast failure that is retried, and the download succeeds on the second attempt.
	 */
	public function test_R9_a_503_answer_is_retried_while_budget_remains(): void
	{
		$this->eachRequestCosts(1);

		$result = $this->fetch('/busy-once');

		$this->assertSame(['/busy-once', '/busy-once'], $this->requests(), 'the 503 must be retried once');
		$this->assertTrue($result->success, 'the retry gets the feed; log was: ' . $this->logText());
	}

	/** R10. The same holds for a 429 (Too Many Requests) answer. */
	public function test_R10_a_429_answer_is_retried_while_budget_remains(): void
	{
		$this->eachRequestCosts(1);

		$result = $this->fetch('/limit-once');

		$this->assertSame(['/limit-once', '/limit-once'], $this->requests(), 'the 429 must be retried once');
		$this->assertTrue($result->success, 'the retry gets the feed; log was: ' . $this->logText());
	}

	/**
	 * R11. Given a server that answers 503 every time, then the retries stop at the attempt
	 * cap of three, and the download fails.
	 */
	public function test_R11_a_server_that_keeps_answering_503_exhausts_the_attempt_cap(): void
	{
		$this->eachRequestCosts(1);

		$result = $this->fetch('/busy');

		$this->assertSame(['/busy', '/busy', '/busy'], $this->requests(), 'three attempts, then no more');
		$this->assertFalse($result->success, 'a feed that only ever answers 503 must fail');
	}

	/**
	 * R12. Given a server that answers 503 every time, then the third 503 stands as the
	 * response: it is reported as the server's answer, not as a failed cURL transfer.
	 */
	public function test_R12_the_last_503_stands_as_the_response(): void
	{
		$this->eachRequestCosts(1);

		$result = $this->fetch('/busy');

		$this->assertFalse($result->success);
		$this->assertStringContainsString('503 Service Unavailable', $this->logText(),
			'the last answer is reported as the 503 it is; log was: ' . $this->logText());
		$this->assertStringNotContainsString('reason=curl_incomplete', $this->logText());
	}

	/**
	 * R13. Given a retried 503 that carried a Location, when the next attempt answers 304 with
	 * none, then that Location is not followed: each attempt's headers stand alone.
	 */
	public function test_R13_a_retried_answer_location_is_not_followed_from_the_next_attempt(): void
	{
		$result = $this->fetch('/busy-moved-once', self::FEED_HOST, 'change_detect');

		$this->assertSame(['/busy-moved-once', '/busy-moved-once'], $this->requests(),
			'only the retried request may be made, no redirect from the earlier answer');
		$this->assertSame('304', $result->responseMeta['status'] ?? NULL);
	}

	/**
	 * R14. Given a retried 503 that carried an ETag, when the next attempt answers 200 with none,
	 * then the download reports no ETag, so the 503's is never stored as the feed's validator.
	 */
	public function test_R14_a_retried_answer_etag_is_not_reported_for_the_next_attempt(): void
	{
		$result = $this->fetch('/busy-tagged-once', self::FEED_HOST, 'change_detect');

		$this->assertSame(['/busy-tagged-once', '/busy-tagged-once'], $this->requests());
		$this->assertTrue($result->success);
		$this->assertSame('200', $result->responseMeta['status'] ?? NULL);
		$this->assertSame('', $result->responseMeta['etag'] ?? NULL, 'the 503 answer\'s ETag must not stand for the 200');
	}

	/**
	 * C2. Control: a 503 answered when the budget left cannot cover the retry wait is not
	 * retried; the download fails on that one answer.
	 */
	public function test_C2_a_503_is_not_retried_when_the_budget_cannot_cover_the_wait(): void
	{
		$GLOBALS['pfb']['curl_retry_sleep'] = 1;
		$GLOBALS['pfb']['download_clock'] = fn (): int => $this->requests() === [] ? 0 : 899500000000;

		$result = $this->fetch('/busy-once');

		$this->assertSame(['/busy-once'], $this->requests(), 'no attempt may follow a wait the budget cannot cover');
		$this->assertFalse($result->success);
	}

	/**
	 * R7. Given a retry wait of 1 s and a first attempt that fails with 0.5 s of budget left,
	 * then no wait and no second attempt are made: the budget left cannot cover the wait.
	 */
	public function test_R7_no_retry_when_the_budget_left_cannot_cover_the_wait(): void
	{
		$GLOBALS['pfb']['curl_retry_sleep'] = 1;
		$GLOBALS['pfb']['download_clock'] = fn (): int => $this->requests() === [] ? 0 : 899500000000;

		$result = $this->fetch('/short');

		$this->assertSame(['/short'], $this->requests(), 'no attempt may follow a wait the budget cannot cover');
		$this->assertStringNotContainsString('Retry [1]', $this->logText());
		$this->assertRefusedOnDeadline($result);
	}

	/** C1. Control: the same six-transfer chain at 100 s each fits the budget and downloads. */
	public function test_C1_chain_within_budget_downloads(): void
	{
		$this->eachRequestCosts(100);

		$result = $this->fetch('/chain/0');

		$this->assertTrue($result->success, 'a chain that fits the budget must download; log was: ' . $this->logText());
		$this->assertCount(6, $this->requests());
		$this->assertStringNotContainsString('reason=deadline', $this->logText());
	}

	/**
	 * R4. A transfer that trickles is cut by libcurl's low-speed abort (about 1 KB/s
	 * over 60 s, the wait for the first byte included), so the deadline is a backstop
	 * and not the only liveness check. Only the settings are pinned here: a behaviour
	 * test would have to stall a transfer for 60 s. The abort itself was proven by a
	 * scaled-down probe against libcurl on Linux, not by this suite.
	 */
	public function test_R4_low_speed_abort_is_set_on_every_feed_transfer(): void
	{
		$defaults = $GLOBALS['pfb']['curl_defaults'];
		$this->assertSame(1024, $defaults[CURLOPT_LOW_SPEED_LIMIT] ?? NULL, 'bytes per second below which a transfer is slow');
		$this->assertSame(60, $defaults[CURLOPT_LOW_SPEED_TIME] ?? NULL, 'seconds a transfer may stay slow before it is aborted');
	}
}
