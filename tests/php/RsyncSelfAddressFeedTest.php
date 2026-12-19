<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * An rsync feed gets no self rule: rsync://<firewall>/module is refused by the feed-host
 * guard like any internal source, unless its address is on the operator's Block
 * Private-Address Exceptions list. An operator who runs an rsync daemon on the box adds
 * the address there.
 *
 * Drives the REAL pfb_download() rsync branch. The host resolves to loopback, where no
 * rsync daemon listens: an admitted feed reaches the rsync spawn and fails there,
 * a refused one never gets past the guard. Only which of the two happened is asserted.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_feed_host_allowed')]
#[CoversFunction('pfb_filter')]
final class RsyncSelfAddressFeedTest extends TestCase
{
	private const GUARD_REFUSAL = 'feed host resolves to a non-permitted address';

	private string $workdir = '';

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var array<string,mixed> saved fixture globals (absent key = was unset) */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$workdir = tempnam(sys_get_temp_dir(), 'pfbrs');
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
		$GLOBALS['pfb_test_resolve_map'] = [];

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']    = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']   = 'now';
	}

	protected function tearDown(): void
	{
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
	}

	private function fetchRsync(string $host, string $path = '/feeds'): PfbDownloadResult
	{
		return pfb_download(new PfbDownloadRequest(
			listUrl: "rsync://{$host}{$path}",
			downloadPath: "{$this->workdir}/feed",
			flex: FALSE,
			header: 'RsyncSelfFeed',
			format: 'rsync',
			logType: 1,
			timeout: 5,
		));
	}

	private function logText(): string
	{
		return (string) @file_get_contents("{$this->workdir}/pfblockerng.log");
	}

	/** R1. An rsync module on a name that answers only with the firewall's address is refused at the guard. */
	public function test_R1_rsync_feed_on_the_firewall_is_refused(): void
	{
		$GLOBALS['pfb_test_resolve_map']['fw.home.arpa.'] = [
			['type' => 'A', 'data' => '127.0.0.1'],
		];

		$result = $this->fetchRsync('fw.home.arpa');

		$log = $this->logText();
		$this->assertFalse($result->success);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
		$this->assertStringNotContainsString('RSYNC', $log, 'a refused feed must never reach the rsync spawn');
	}

	/** R2. The same holds for an rsync module named by the loopback address itself. */
	public function test_R2_rsync_feed_on_the_loopback_address_is_refused(): void
	{
		$result = $this->fetchRsync('127.0.0.1');

		$log = $this->logText();
		$this->assertFalse($result->success);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log, 'log was: ' . $log);
		$this->assertStringNotContainsString('RSYNC', $log);
	}

	/** C1. Control: with the address on the Exceptions list, the rsync feed on the firewall reaches the rsync transfer. */
	public function test_C1_allowlisted_rsync_feed_on_the_firewall_reaches_the_transfer(): void
	{
		$GLOBALS['pfb_test_resolve_map']['fw.home.arpa.'] = [
			['type' => 'A', 'data' => '127.0.0.1'],
		];
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode('127.0.0.1'));

		$this->fetchRsync('fw.home.arpa');

		$log = $this->logText();
		$this->assertStringNotContainsString(self::GUARD_REFUSAL, $log);
		$this->assertStringContainsString('RSYNC', $log, 'the allowlisted feed must reach the rsync transfer; log was: ' . $log);
	}

	/**
	 * R3. Given a host that answers a public address when the feed is vetted at entry and
	 * only the firewall's address when the rsync branch resolves it again, then the feed
	 * never reaches the rsync spawn: the rsync branch vets the answer it pins, and the
	 * firewall's own address is refused there like any internal one.
	 */
	public function test_R3_public_then_self_answer_for_a_nested_path_is_refused(): void
	{
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['changing-answer.example.'] = function () use (&$lookups): array {
			$lookups++;
			return [['type' => 'A', 'data' => $lookups <= 2 ? '203.0.113.7' : '127.0.0.1']];
		};

		$result = $this->fetchRsync('changing-answer.example', '/module/deep/secret');

		$log = $this->logText();
		$this->assertGreaterThan(2, $lookups, 'the rsync branch must resolve the host again after entry vetting');
		$this->assertFalse($result->success);
		$this->assertStringNotContainsString('RSYNC', $log, 'a rebound host must never reach the rsync spawn; log was: ' . $log);
		$this->assertStringContainsString(self::GUARD_REFUSAL, $log);
	}

	/**
	 * R4. Given the firewall's address on the Exceptions list, then an rsync feed on the firewall
	 * passes URL vetting in every form, a module path and the host::module form included: the
	 * self-hosted web-root rule is for http feeds, and rsync gets none.
	 */
	public function test_R4_allowlisted_rsync_feed_on_the_firewall_passes_url_vetting_in_every_form(): void
	{
		$GLOBALS['pfb_test_resolve_map']['fw.home.arpa.'] = [
			['type' => 'A', 'data' => '127.0.0.1'],
		];
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode('127.0.0.1'));

		foreach (['rsync://fw.home.arpa/feeds/list.txt', 'fw.home.arpa::feeds/list.txt', 'fw.home.arpa::feeds'] as $url) {
			$this->assertTrue(pfb_filter($url, PFB_FILTER_URL, 'test'), "{$url} must pass vetting; error log: "
			    . (string) @file_get_contents("{$this->workdir}/error.log"));
		}
	}

	/**
	 * R5. Given no Exceptions entry, then URL vetting refuses an rsync feed on the firewall, as the
	 * download does: the feed is not accepted on save only to fail on every update.
	 */
	public function test_R5_rsync_feed_on_the_firewall_fails_url_vetting_as_the_download_does(): void
	{
		$GLOBALS['pfb_test_resolve_map']['fw.home.arpa.'] = [
			['type' => 'A', 'data' => '127.0.0.1'],
		];

		$this->assertFalse(pfb_filter('rsync://fw.home.arpa/feeds', PFB_FILTER_URL, 'test'));
		$this->assertFalse($this->fetchRsync('fw.home.arpa')->success);
	}

	/** C2. Control: an http feed on the firewall's web root stays a self-hosted feed. */
	public function test_C2_http_feed_on_the_firewall_web_root_stays_self_hosted(): void
	{
		$GLOBALS['pfb_test_resolve_map']['fw.home.arpa.'] = [
			['type' => 'A', 'data' => '127.0.0.1'],
		];

		$this->assertTrue(pfb_filter('http://fw.home.arpa/feed.txt', PFB_FILTER_URL, 'test'));
		$this->assertTrue(pfb_filter('http://fw.home.arpa/feed.txt', PFB_FILTER_URL, 'test', '', TRUE));
	}
}
