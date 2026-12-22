<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A feed URL is fetched from the firewall itself (the local reader, not cURL) only when entry
 * vetting found it self-hosted: every answer is the box, served from the web root. The local
 * reader resolves the name again and dials that address only while every answer is still the
 * firewall, keeping the feed's host name for the request and TLS. A URL entry vetted as a
 * remote host keeps the remote path, whatever a later lookup answers.
 *
 * Drives the REAL pfb_download(). The resolver is $GLOBALS['pfb_test_resolve_map']; a
 * Closure entry changes its answer between lookups (a host whose answer changes).
 */
/**
 * Stands in for PHP's http:// wrapper: records every open (URL and context options)
 * and serves a short body, so a row can tell whether the local reader dialled.
 */
final class PfbSelfRouteHttpRecorder
{
	/** @var list<array{url: string, options: array<string, mixed>}> */
	public static array $opens = [];

	/** @var resource|null set by PHP */
	public $context;

	private bool $served = FALSE;

	public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
	{
		self::$opens[] = ['url' => $path, 'options' => is_resource($this->context) ? stream_context_get_options($this->context) : []];
		return TRUE;
	}

	public function stream_read(int $count): string
	{
		if ($this->served) {
			return '';
		}
		$this->served = TRUE;
		return "203.0.113.9\n";
	}

	public function stream_eof(): bool
	{
		return $this->served;
	}

	/** @return array<int|string, int> */
	public function stream_stat(): array
	{
		return [];
	}

	public function stream_set_option(int $option, int $arg1, ?int $arg2): bool
	{
		return FALSE;
	}

	public function stream_close(): void
	{
	}
}

#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_filter')]
#[CoversFunction('pfb_log_feed_host_reject')]
#[CoversFunction('pfb_update_check')]
final class DownloadSelfHostedRouteTest extends TestCase
{
	private const GUARD_REFUSAL = 'feed host resolves to a non-permitted address';

	private string $workdir = '';

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var array<string,mixed> saved fixture globals (absent key = was unset) */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->clearLocalNetworks();
		$workdir = tempnam(sys_get_temp_dir(), 'pfbsh');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map'] as $g) {
			if (array_key_exists($g, $GLOBALS)) {
				$this->savedGlobals[$g] = $GLOBALS[$g];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_configured_ips'] = ['192.168.1.1', '198.51.100.7'];
		$GLOBALS['pfb_test_resolve_map'] = [];

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'curl_retry_sleep', 'skipfeed', 'dbdir'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']              = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']           = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']             = 'now';
		$GLOBALS['pfb']['curl_retry_sleep'] = 0;
		$GLOBALS['pfb']['skipfeed']         = 0;

		PfbSelfRouteHttpRecorder::$opens = [];
		$this->assertTrue(stream_wrapper_unregister('http'));
		$this->assertTrue(stream_wrapper_register('http', PfbSelfRouteHttpRecorder::class));
	}

	protected function tearDown(): void
	{
		stream_wrapper_restore('http');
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
		foreach ((array) glob("{$this->workdir}/*") as $f) {
			@unlink((string) $f);
		}
		@rmdir($this->workdir);
		$this->clearLocalNetworks();
	}

	private function clearLocalNetworks(): void
	{
		unset(
			$GLOBALS['pfb']['feed_local_networks'],
			$GLOBALS['pfb_test_interfaces'],
			$GLOBALS['pfb_test_interfaces_with_gateway'],
			$GLOBALS['pfb_test_interfaces_with_gatewayv6'],
			$GLOBALS['pfb_test_configured_ipv6'],
			$GLOBALS['pfb_test_interface_subnetv6'],
		);
	}

	/** LAN IPv6 is track6: only the runtime address, nothing static in config. */
	private function seedLan(): void
	{
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['pfb_test_interfaces_with_gateway'] = [];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = [];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8:100:1::1'];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['lan' => '64'];
	}

	private function fetch(string $url): PfbDownloadResult
	{
		return pfb_download(new PfbDownloadRequest(
			listUrl: $url,
			downloadPath: "{$this->workdir}/feed",
			flex: FALSE,
			header: 'SelfRouteFeed',
			format: '',
			logType: 1,
			timeout: 5,
		));
	}

	private function logText(): string
	{
		return (string) @file_get_contents("{$this->workdir}/pfblockerng.log");
	}

	/**
	 * R1. Given a host that answers a public address while entry vets the URL and only the
	 * firewall's public address afterwards, when its web-root feed is downloaded, then the
	 * download stays on the remote path and the guard refuses the firewall's address there.
	 */
	public function test_R1_a_remote_url_that_later_answers_the_firewall_is_refused_not_fetched_locally(): void
	{
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['changing-answer.example.'] = function () use (&$lookups): array {
			$lookups++;
			return [['type' => 'A', 'data' => $lookups <= 2 ? '203.0.113.50' : '198.51.100.7']];
		};

		$result = $this->fetch('http://changing-answer.example/feed.txt');

		$log = $this->logText();
		$this->assertGreaterThan(2, $lookups, 'the download must resolve the host again after entry vetting');
		$this->assertFalse($result->success);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'the remote path must vet the address it dials; log was: ' . $log);
	}

	/**
	 * R2. Given a self-hosted URL on a nested path, which URL vetting refuses on the web-root
	 * rule, then the main log does not blame the feed-host guard for it.
	 */
	public function test_R2_a_self_hosted_nested_path_is_not_logged_as_a_guard_refusal(): void
	{
		$result = $this->fetch('http://127.0.0.1/nested/list.txt');

		$log = $this->logText();
		$this->assertFalse($result->success);
		$this->assertStringNotContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
		$this->assertStringContainsString('Invalid URL (not allowed)', (string) @file_get_contents("{$this->workdir}/error.log"));
	}

	/**
	 * R3. Given the same host on a scheduled change check, then the check goes through the
	 * guarded download probe; it is not taken for a local feed on the later answer.
	 */
	public function test_R3_the_change_check_of_a_remote_url_that_later_answers_the_firewall_uses_the_probe(): void
	{
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['changing-answer.example.'] = function () use (&$lookups): array {
			$lookups++;
			return [['type' => 'A', 'data' => $lookups <= 2 ? '203.0.113.50' : '198.51.100.7']];
		};
		$this->assertNotFalse(file_put_contents("{$this->workdir}/ChangingAnswer_v4.txt", "203.0.113.9\n"));
		$this->assertNotFalse(file_put_contents("{$this->workdir}/ChangingAnswer_v4.orig", "203.0.113.9\n"));

		pfb_update_check('ChangingAnswer_v4', 'http://changing-answer.example/feed.txt', $this->workdir, $this->workdir, '', '', '_v4');

		$log = $this->logText();
		$this->assertStringContainsString('( change check )', $log, 'the remote URL must be checked by the download probe; log was: ' . $log);
	}

	/**
	 * R4. Given the change check vetted a host as remote, when the download it starts sees
	 * only the firewall's address, then the download keeps the remote route: the guard
	 * refuses the address and the URL is never opened.
	 */
	public function test_R4_the_change_check_keeps_its_remote_verdict_for_the_download_it_starts(): void
	{
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['changing-answer.example.'] = function () use (&$lookups): array {
			$lookups++;
			return [['type' => 'A', 'data' => $lookups <= 2 ? '203.0.113.50' : '198.51.100.7']];
		};
		$this->assertNotFalse(file_put_contents("{$this->workdir}/ChangingAnswer_v4.txt", "203.0.113.9\n"));
		$this->assertNotFalse(file_put_contents("{$this->workdir}/ChangingAnswer_v4.orig", "203.0.113.9\n"));

		pfb_update_check('ChangingAnswer_v4', 'http://changing-answer.example/feed.txt', $this->workdir, $this->workdir, '', '', '_v4');

		$log = $this->logText();
		$this->assertSame([], PfbSelfRouteHttpRecorder::$opens, 'the feed URL must not be opened; log was: ' . $log);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
	}

	/**
	 * R5. Given a self-hosted URL whose first answer is the firewall and whose later answer is
	 * another internal host, then the local fetch is refused: it dials only an address that is
	 * still the firewall when it connects.
	 */
	public function test_R5_a_self_hosted_url_that_later_answers_another_host_is_not_opened(): void
	{
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['fw.example.'] = function () use (&$lookups): array {
			$lookups++;
			return [['type' => 'A', 'data' => $lookups <= 1 ? '198.51.100.7' : '10.9.8.7']];
		};

		$result = $this->fetch('http://fw.example/feed.txt');

		$log = $this->logText();
		$this->assertFalse($result->success);
		$this->assertSame([], PfbSelfRouteHttpRecorder::$opens, 'the URL must not be opened; log was: ' . $log);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
	}

	/**
	 * C2. Control: a self-hosted URL whose every answer is the firewall is read locally, from
	 * the vetted address, with the feed's host name kept for the request and for TLS.
	 */
	public function test_C2_a_self_hosted_url_is_read_from_the_vetted_firewall_address(): void
	{
		$GLOBALS['pfb_test_resolve_map']['fw.example.'] = [
			['type' => 'A', 'data' => '198.51.100.7'],
		];

		$this->fetch('http://fw.example:8080/feed.txt');

		$this->assertCount(1, PfbSelfRouteHttpRecorder::$opens, 'log was: ' . $this->logText());
		$open = PfbSelfRouteHttpRecorder::$opens[0];
		$this->assertSame('http://198.51.100.7:8080/feed.txt', $open['url']);
		$this->assertSame('Host: fw.example:8080', $open['options']['http']['header'] ?? NULL);
		$this->assertSame('fw.example', $open['options']['ssl']['peer_name'] ?? NULL);
	}

	/**
	 * R8. Given a self-hosted URL whose later lookup answers the firewall and another host,
	 * then the local fetch is refused: every answer must still be the firewall.
	 */
	public function test_R8_a_self_hosted_url_that_later_also_answers_another_host_is_not_opened(): void
	{
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['fw.example.'] = function () use (&$lookups): array {
			$lookups++;
			return $lookups <= 1
			    ? [['type' => 'A', 'data' => '198.51.100.7']]
			    : [['type' => 'A', 'data' => '198.51.100.7'], ['type' => 'A', 'data' => '10.9.8.7']];
		};

		$result = $this->fetch('http://fw.example/feed.txt');

		$log = $this->logText();
		$this->assertFalse($result->success);
		$this->assertSame([], PfbSelfRouteHttpRecorder::$opens, 'the URL must not be opened; log was: ' . $log);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
	}

	/** R9. Given a self-hosted URL whose name no longer resolves when it is fetched, then the fetch is refused. */
	public function test_R9_a_self_hosted_url_that_no_longer_resolves_is_not_opened(): void
	{
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['fw.example.'] = function () use (&$lookups): array|false {
			$lookups++;
			return $lookups <= 1 ? [['type' => 'A', 'data' => '198.51.100.7']] : FALSE;
		};

		$result = $this->fetch('http://fw.example/feed.txt');

		$log = $this->logText();
		$this->assertFalse($result->success);
		$this->assertSame([], PfbSelfRouteHttpRecorder::$opens, 'the URL must not be opened; log was: ' . $log);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
	}

	/** C4. Control: a self-hosted name answering the firewall's IPv6 address is read from that address, bracketed. */
	public function test_C4_a_self_hosted_ipv6_address_is_dialled_in_brackets(): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = '2001:db8::1';
		$GLOBALS['pfb_test_resolve_map']['fw6.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8::1'],
		];

		$this->fetch('http://fw6.example:8080/feed.txt');

		$this->assertCount(1, PfbSelfRouteHttpRecorder::$opens, 'log was: ' . $this->logText());
		$this->assertSame('http://[2001:db8::1]:8080/feed.txt', PfbSelfRouteHttpRecorder::$opens[0]['url']);
		$this->assertSame('Host: fw6.example:8080', PfbSelfRouteHttpRecorder::$opens[0]['options']['http']['header'] ?? NULL);
	}

	/** R6. A scheduled check of a local-file feed whose content is unchanged needs no download. */
	public function test_R6_the_change_check_of_an_unchanged_local_file_feed_downloads_nothing(): void
	{
		$GLOBALS['pfb']['dbdir'] = $this->workdir;
		$this->assertNotFalse(file_put_contents("{$this->workdir}/source.txt", "203.0.113.9\n"));
		$this->assertNotFalse(file_put_contents("{$this->workdir}/Local_v4.txt", "203.0.113.9\n"));
		$this->assertNotFalse(file_put_contents("{$this->workdir}/Local_v4.orig", "203.0.113.9\n"));

		pfb_update_check('Local_v4', "{$this->workdir}/source.txt", $this->workdir, $this->workdir, '', '', '_v4');

		$log = $this->logText();
		$this->assertStringContainsString('( local feed unchanged )', $log, 'log was: ' . $log);
		$this->assertStringNotContainsString('( change check )', $log);
	}

	/**
	 * R7. Given a self-hosted URL on a nested path, then the scheduled check does not blame the
	 * feed-host guard either; C3 shows it still does for an internal host.
	 */
	public function test_R7_the_change_check_does_not_log_a_self_hosted_nested_path_as_a_guard_refusal(): void
	{
		pfb_update_check('Nested_v4', 'http://127.0.0.1/nested/list.txt', $this->workdir, $this->workdir, '', '', '_v4');

		$this->assertStringNotContainsString(self::GUARD_REFUSAL, $this->logText(), 'log was: ' . $this->logText());
	}

	/** C3. Control: the scheduled check logs an internal feed host as a guard refusal. */
	public function test_C3_the_change_check_logs_an_internal_host_as_a_guard_refusal(): void
	{
		$GLOBALS['pfb_test_resolve_map']['lan.example.'] = [
			['type' => 'A', 'data' => '10.9.8.7'],
		];

		pfb_update_check('Lan_v4', 'http://lan.example/list.txt', $this->workdir, $this->workdir, '', '', '_v4');

		$this->assertStringContainsString(self::GUARD_REFUSAL, $this->logText(), 'log was: ' . $this->logText());
	}

	/** C1. Control: a remote host whose every answer is internal is still logged as a guard refusal. */
	public function test_C1_a_remote_host_answering_an_internal_address_is_logged_as_a_guard_refusal(): void
	{
		$GLOBALS['pfb_test_resolve_map']['lan.example.'] = [
			['type' => 'A', 'data' => '10.9.8.7'],
		];

		$result = $this->fetch('http://lan.example/nested/list.txt');

		$log = $this->logText();
		$this->assertFalse($result->success);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
	}

	/**
	 * A host that answers a public address while entry vets the URL, and a LAN global IPv6 address
	 * when the http branch resolves it again, is refused before any connection.
	 */
	public function test_a_remote_url_that_later_answers_a_lan_global_ipv6_host_is_refused_before_connecting(): void
	{
		$this->seedLan();
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['lan.feed.example.'] = function () use (&$lookups): array {
			$lookups++;
			return [['type' => 'AAAA', 'data' => $lookups <= 2 ? '203.0.113.50' : '2001:db8:100:1::2']];
		};
		$hadConnect = array_key_exists(CURLOPT_CONNECTTIMEOUT, $GLOBALS['pfb']['curl_defaults']);
		$savedConnect = $hadConnect ? $GLOBALS['pfb']['curl_defaults'][CURLOPT_CONNECTTIMEOUT] : NULL;
		$GLOBALS['pfb']['curl_defaults'][CURLOPT_CONNECTTIMEOUT] = 1;

		try {
			$result = pfb_download(new PfbDownloadRequest(
				listUrl: 'http://lan.feed.example/list.txt',
				downloadPath: "{$this->workdir}/feed",
				flex: FALSE,
				header: 'SelfRouteFeed',
				format: '',
				logType: 1,
				timeout: 1,
			));
		} finally {
			if ($hadConnect) {
				$GLOBALS['pfb']['curl_defaults'][CURLOPT_CONNECTTIMEOUT] = $savedConnect;
			} else {
				unset($GLOBALS['pfb']['curl_defaults'][CURLOPT_CONNECTTIMEOUT]);
			}
		}

		$log = $this->logText();
		$this->assertGreaterThan(2, $lookups, 'the http branch must resolve the host again after entry vetting');
		$this->assertStringContainsString(
			self::GUARD_REFUSAL,
			$log,
			'a host on a network behind the firewall is refused before any connection; log was: ' . $log
		);
		$this->assertStringNotContainsString('cURL Error', $log, 'the refusal must happen before a connection; log was: ' . $log);
		$this->assertFalse($result->success);
	}
}
