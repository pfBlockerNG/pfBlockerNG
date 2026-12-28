<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/HttpFixtureReadiness.php';
require_once __DIR__ . '/SyncPrereqSeedTrait.php';

/**
 * A feed URL can carry its subscriber's key in the query or in a path segment. The
 * download must not hand that URL to anyone else: no Referer on a followed redirect,
 * and logs keep only scheme, host, port and the last path segment. With a system
 * proxy the download goes through it: the host name is still checked here, but the
 * proxy resolves it itself, so the address cannot be pinned; one notice says so.
 *
 * The cURL rows drive the REAL pfb_download() against a local `php -S` server that
 * records every request and its Referer header.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_redact_url')]
final class FeedDownloadSecretsTest extends TestCase
{
	use SyncPrereqSeedTrait;

	private const FULL_BODY = 'SECRETS-FEED-BODY';
	private const KEY       = 'k3y-0f-the-subscr1ber';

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
		$workdir = tempnam(sys_get_temp_dir(), 'pfbsec');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map', 'pfb_test_file_notices'] as $g) {
			if (array_key_exists($g, $GLOBALS)) {
				$this->savedGlobals[$g] = $GLOBALS[$g];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		// Loopback first (the pinned address the fixture listens on, admitted by the allowlist)
		// plus a public address so the host is not classified self-hosted.
		$GLOBALS['pfb_test_resolve_map'] = [
			'secrets-feed.example.' => [
				['type' => 'A', 'data' => '127.0.0.1'],
				['type' => 'A', 'data' => '203.0.113.71'],
			],
			'localhost.' => [
				['type' => 'A', 'data' => '127.0.0.1'],
				['type' => 'A', 'data' => '203.0.113.72'],
			],
		];
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode('127.0.0.1'));

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'curl_retry_sleep', 'curl_defaults'] as $k) {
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
		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map', 'pfb_test_file_notices'] as $g) {
			if (array_key_exists($g, $this->savedGlobals)) {
				$GLOBALS[$g] = $this->savedGlobals[$g];
			} else {
				unset($GLOBALS[$g]);
			}
		}
		$this->savedGlobals = [];
		foreach ((array) glob("{$this->workdir}/*") as $f) {
			@unlink((string) $f);
		}
		@rmdir($this->workdir);
	}

	/**
	 * Routes: every non-readiness request is logged as "<uri> referer=<Referer header>".
	 *  /start  302 -> /final        /final  a complete 200
	 *  /login  a proxy that asks for a login: 407 without user "feeds", password "p:w", else as /final
	 *  /login-negotiate  the same proxy, which offers Negotiate (Kerberos) before Basic
	 * A proxied request arrives with an absolute URI, so it is logged as such.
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
file_put_contents(getenv('REQ_LOG'), $uri . ' referer=' . ($_SERVER['HTTP_REFERER'] ?? '') . PHP_EOL, FILE_APPEND);
header('Content-Type: text/plain');
if (str_starts_with(parse_url($uri, PHP_URL_PATH) ?? '', '/start')) {
	http_response_code(302);
	header('Location: /final');
	return;
}
if (str_starts_with(parse_url($uri, PHP_URL_PATH) ?? '', '/login')
    && ($_SERVER['HTTP_PROXY_AUTHORIZATION'] ?? '') !== 'Basic ' . base64_encode('feeds:p:w')) {
	http_response_code(407);
	if (str_contains($uri, '/login-negotiate')) {
		header('Proxy-Authenticate: Negotiate');
	}
	header('Proxy-Authenticate: Basic realm="proxy"', FALSE);
	echo 'login required';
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

	/** @return list<string> the requests the fixture server received, in order */
	private function requests(): array
	{
		$lines = @file("{$this->workdir}/requests.log", FILE_IGNORE_NEW_LINES);
		return $lines === FALSE ? [] : $lines;
	}

	private function logText(): string
	{
		return (string) @file_get_contents((string) $GLOBALS['pfb']['log']);
	}

	private function fetch(string $url): PfbDownloadResult
	{
		return pfb_download(new PfbDownloadRequest(
			listUrl: $url,
			downloadPath: "{$this->workdir}/feed",
			flex: FALSE,
			header: 'SecretsFeed',
			format: '',
			logType: 1,
			timeout: 30,
		));
	}

	// --- Referer ------------------------------------------------------------------

	/**
	 * R1. Given Block Private-Address off (libcurl follows the redirect itself) and a
	 * key in the feed URL, then the redirect target receives no Referer.
	 */
	public function test_R1_a_followed_redirect_sends_no_referer(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');

		$result = $this->fetch("http://localhost:{$this->port}/start?apikey=" . self::KEY);

		$this->assertTrue($result->success, 'log was: ' . $this->logText());
		$this->assertSame(['/start?apikey=' . self::KEY . ' referer=', '/final referer='], $this->requests(),
			'no request may carry a Referer');
	}

	// --- Proxy --------------------------------------------------------------------

	/** @return list<array<string,mixed>> the notices filed about downloading through the proxy */
	private function proxyNotices(): array
	{
		return array_values(array_filter($GLOBALS['pfb_test_file_notices'] ?? [],
			static fn (array $n): bool => $n['id'] === 'pfBlockerNG Proxy'));
	}

	/**
	 * R3. Given a system proxy and Block Private-Address on, then the download goes through the
	 * proxy: the host name is still checked here, and the proxy is sent the request.
	 */
	public function test_R3_proxy_with_the_host_guard_on_is_used(): void
	{
		$GLOBALS['pfb']['curl_defaults'][CURLOPT_PROXY] = "http://127.0.0.1:{$this->port}";

		$result = $this->fetch("http://secrets-feed.example:{$this->port}/final");

		$this->assertTrue($result->success, 'log was: ' . $this->logText());
		$this->assertCount(1, $this->requests());
		$this->assertStringStartsWith("http://secrets-feed.example:{$this->port}/final", $this->requests()[0], 'the request went through the proxy');
	}

	/**
	 * R5. Given a system proxy and Block Private-Address on, then a feed host whose name resolves
	 * to an internal address is still refused here, and nothing is sent to the proxy.
	 */
	public function test_R5_through_the_proxy_an_internal_host_name_is_still_refused(): void
	{
		$GLOBALS['pfb_test_resolve_map']['internal-feed.example.'] = [['type' => 'A', 'data' => '10.0.0.9']];
		$GLOBALS['pfb']['curl_defaults'][CURLOPT_PROXY] = "http://127.0.0.1:{$this->port}";

		$result = $this->fetch("http://internal-feed.example:{$this->port}/final");

		$this->assertFalse($result->success);
		$this->assertSame([], $this->requests(), 'no request may reach the proxy');
		$this->assertStringContainsString('[ SecretsFeed ] feed host resolves to a non-permitted address', $this->logText(),
			'log was: ' . $this->logText());
	}

	/**
	 * R7. Given a system proxy and Block Private-Address on, then one notice says the guard is
	 * weaker through the proxy: raised once, not once per feed.
	 */
	public function test_R7_one_notice_says_the_guard_is_weaker_through_the_proxy(): void
	{
		$GLOBALS['pfb']['curl_defaults'][CURLOPT_PROXY] = "http://127.0.0.1:{$this->port}";
		$this->assertSame([], $this->proxyNotices(), 'before-state: no proxy notice');

		$this->fetch("http://secrets-feed.example:{$this->port}/final");
		$this->fetch("http://secrets-feed.example:{$this->port}/final?second");

		$notices = $this->proxyNotices();
		$this->assertCount(1, $notices, 'one notice for every download through the proxy');
		$this->assertStringContainsString('system proxy', $notices[0]['notice']);
		$this->assertStringContainsString('Block Private-Address', $notices[0]['notice']);
	}

	/** C3. Control: without a system proxy, no proxy notice is raised. */
	public function test_C3_no_proxy_notice_without_a_system_proxy(): void
	{
		$result = $this->fetch("http://secrets-feed.example:{$this->port}/final");

		$this->assertTrue($result->success, 'log was: ' . $this->logText());
		$this->assertSame([], $this->proxyNotices());
	}

	/**
	 * R6. Given no system proxy but a proxy in the environment, then the download still
	 * connects to the vetted address itself: only the configured system proxy is used.
	 */
	public function test_R6_an_environment_proxy_is_not_used(): void
	{
		putenv("http_proxy=http://127.0.0.1:{$this->port}");
		try {
			$result = $this->fetch("http://secrets-feed.example:{$this->port}/final");
		} finally {
			putenv('http_proxy');
		}

		$this->assertTrue($result->success, 'log was: ' . $this->logText());
		$this->assertSame(['/final referer='], $this->requests(), 'the request must go to the vetted address, not through the proxy');
		$this->assertSame('', $GLOBALS['pfb']['curl_defaults'][CURLOPT_PROXY] ?? NULL, 'no system proxy means no proxy at all');
	}

	/** C1. Control: with Block Private-Address off, the same download goes through the proxy. */
	public function test_C1_proxy_with_the_host_guard_off_is_used(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$GLOBALS['pfb']['curl_defaults'][CURLOPT_PROXY] = "http://127.0.0.1:{$this->port}";

		// A proxy bypass list in the test's environment would send 'localhost' around the proxy.
		$saved = ['no_proxy' => getenv('no_proxy'), 'NO_PROXY' => getenv('NO_PROXY')];
		putenv('no_proxy');
		putenv('NO_PROXY');
		try {
			$result = $this->fetch("http://localhost:{$this->port}/final");
		} finally {
			foreach ($saved as $name => $value) {
				putenv($value === FALSE ? $name : "{$name}={$value}");
			}
		}

		$this->assertTrue($result->success, 'log was: ' . $this->logText());
		$this->assertCount(1, $this->requests());
		$this->assertStringStartsWith("http://localhost:{$this->port}/final", $this->requests()[0], 'the request went through the proxy');
	}

	/** @return array<int, mixed> the cURL options pfb_global() makes of the fixture server as system proxy with this login */
	private function proxyDefaults(string $user, string $password): array
	{
		$pfb = $GLOBALS['pfb'];
		$this->seedSyncPrereqs();
		config_set_path('system/proxyurl', '127.0.0.1');
		config_set_path('system/proxyport', (string) $this->port);
		config_set_path('system/proxyuser', $user);
		config_set_path('system/proxypass', $password);
		$GLOBALS['pfb']['folder_array'] = [];
		try {
			pfb_global();
			return $GLOBALS['pfb']['curl_defaults'];
		} finally {
			$GLOBALS['pfb'] = $pfb;
		}
	}

	/** @return array<string, array{string, bool, 2?: string}> the stored proxy password, whether the feed is downloaded, the path */
	public static function proxyLogins(): array
	{
		return ['right password' => ['p:w', TRUE], 'wrong password' => ['other', FALSE],
			'right password, Negotiate offered too' => ['p:w', TRUE, 'login-negotiate']];
	}

	/**
	 * R10. Given a system proxy that asks for a login, with a user name and password in System > Advanced > Miscellaneous,
	 * then the download sends that login: the feed arrives whole with the right one and not at all with a wrong one.
	 * A proxy that also offers Negotiate gets it too: the firewall has no Kerberos ticket, only the user name and password.
	 */
	#[DataProvider('proxyLogins')]
	public function test_R10_the_system_proxys_login_is_sent(string $password, bool $downloaded, string $path = 'login'): void
	{
		$GLOBALS['pfb']['curl_defaults'] = $this->proxyDefaults('feeds', $password);

		$result = $this->fetch("http://secrets-feed.example:{$this->port}/{$path}");

		$this->assertSame($downloaded, $result->success, 'log was: ' . $this->logText());
		if ($downloaded) {
			$this->assertSame(self::FULL_BODY, rtrim((string) file_get_contents("{$this->workdir}/feed.orig")),
				'the list alone, without the answer that asked for the login');
			$this->assertCount(2, $this->requests(), 'the request the proxy asks for a login, then the same one with it');
			$this->assertStringNotContainsString('cURL Error', $this->logText(), 'the login is no failed attempt that waits for a retry');
		}
	}

	/** @return array<string, array{string, string, bool}> user name, password, whether cURL gets a login */
	public static function storedProxyLogins(): array
	{
		return ['both' => ['feeds', 'p:w', TRUE], 'no password' => ['feeds', '', FALSE], 'no user name' => ['', 'p:w', FALSE],
			'neither' => ['', '', FALSE]];
	}

	/** R11. Given a system proxy, then cURL gets a login only when both a user name and a password are stored. */
	#[DataProvider('storedProxyLogins')]
	public function test_R11_half_a_proxy_login_is_not_used(string $user, string $password, bool $login): void
	{
		$defaults = $this->proxyDefaults($user, $password);

		$this->assertSame('127.0.0.1', $defaults[CURLOPT_PROXY], 'the proxy is used either way');
		$this->assertSame($login, array_key_exists(CURLOPT_PROXYAUTH, $defaults));
		$this->assertSame($login ? "{$user}:{$password}" : NULL, $defaults[CURLOPT_PROXYUSERPWD] ?? NULL);
	}

	/** R8. With Block Private-Address off nothing is unchecked, so no proxy notice is raised. */
	public function test_R8_no_proxy_notice_with_the_host_guard_off(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$GLOBALS['pfb']['curl_defaults'][CURLOPT_PROXY] = "http://127.0.0.1:{$this->port}";

		$this->fetch("http://localhost:{$this->port}/final");

		$this->assertSame([], $this->proxyNotices());
	}

	/** R9. The notice is filed for pfBlockerNG at the General page, at the notice priority it uses for a warning. */
	public function test_R9_the_proxy_notice_points_at_the_general_page(): void
	{
		pfb_feed_proxy_notice();

		$notices = $this->proxyNotices();
		$this->assertCount(1, $notices);
		$this->assertSame('pfBlockerNG', $notices[0]['category']);
		$this->assertSame('/pfblockerng/pfblockerng_general.php', $notices[0]['url']);
		$this->assertSame(2, $notices[0]['priority']);
	}

	/** R10. A standing notice with the same id but other text (an earlier wording) does not stand for this one. */
	public function test_R10_a_notice_with_other_text_does_not_stand_for_the_proxy_notice(): void
	{
		file_notice('pfBlockerNG Proxy', 'an earlier wording', 'pfBlockerNG', '/pfblockerng/pfblockerng_general.php', 2);

		pfb_feed_proxy_notice();

		$this->assertCount(2, $this->proxyNotices(), 'the current text is filed beside the earlier one');
	}

	// --- Redaction ----------------------------------------------------------------

	/** @return array<string, array{string, string}> */
	public static function redactionProvider(): array
	{
		$e = "\u{2026}";
		return [
			'PhishTank key in a middle segment' => [
				'https://data.phishtank.com/data/' . self::KEY . '/online-valid.csv.bz2',
				"https://data.phishtank.com/{$e}/online-valid.csv.bz2",
			],
			'ETPRO code in the first segment' => [
				'https://rules.emergingthreatspro.com/' . self::KEY . '/reputation/iprepdata.txt.gz',
				"https://rules.emergingthreatspro.com/{$e}/iprepdata.txt.gz",
			],
			'port kept, query still redacted' => [
				'https://feed.example:8443/a/' . self::KEY . '/list.txt?token=' . self::KEY,
				"https://feed.example:8443/{$e}/list.txt?[redacted]",
			],
			'trailing slash keeps the empty last segment' => [
				'https://feed.example/' . self::KEY . '/x/',
				"https://feed.example/{$e}/",
			],
			'rsync shorthand fallback' => [
				'user:pw@feed.example::module/' . self::KEY . '/list.txt',
				"feed.example::module/{$e}/list.txt",
			],
			'URL parse_url() cannot parse: scheme only' => [
				'http:///data/' . self::KEY . '/feed.txt',
				"http://{$e}",
			],
		];
	}

	/** R4. A key in a path segment other than the last never reaches a log line. */
	#[DataProvider('redactionProvider')]
	public function test_R4_only_the_last_path_segment_is_kept(string $url, string $expected): void
	{
		$this->assertSame($expected, pfb_redact_url($url));
	}

	/** @return array<string, array{string}> */
	public static function unchangedProvider(): array
	{
		return [
			'one segment'      => ['https://feed.example/list.txt'],
			'no path'          => ['https://feed.example'],
			'root only'        => ['https://feed.example/'],
			'rsync one segment' => ['feed.example::module/list.txt'],
		];
	}

	/** C2. Control: a URL with no middle segment is logged as before. */
	#[DataProvider('unchangedProvider')]
	public function test_C2_a_url_with_no_middle_segment_is_unchanged(string $url): void
	{
		$this->assertSame($url, pfb_redact_url($url));
	}
}
