<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Entry URL-vetting rejection visibility (issue #811). When pfb_filter()
 * rejects a feed URL at an entry gate, the reason-bearing line lands in
 * error.log ONLY (pfb_filter's own logtype-6 call) and the fetch-time gate
 * that WOULD log a header-scoped "[ header ] <reason> -- skipped" line to the
 * main log is statically unreachable (the caller returns before any download).
 * #811's shared helper pfb_log_feed_host_reject() re-runs the SAME guard
 * (pfb_feed_host_allowed) at every entry-reject site -- pfb_download()'s entry
 * branch AND pfb_update_check()'s upstream reject -- landing the line in
 * the MAIN log iff the guard is why vetting failed.
 *
 * pfb_download()'s post-download stages (MIME/decompress) are not off-appliance
 * unit-testable (exec); the entry early-return path needs none of that, so it is
 * exercised directly here (the cURL loop itself is driven for real by
 * DownloadRetryBodyResetTest against a loopback fixture server).
 * pfb_update_check() is loaded through the package umbrella and has a direct
 * invalid-URL test below; the helper-direct tests retain guard-specific
 * coverage.
 *
 * Scenario: an internal-resolving feed host rejected at entry vetting becomes
 * ALSO visible in the main log, header-scoped and reason-bearing -- but only
 * when the guard itself is why entry vetting failed.
 *   Background:
 *     Given the feed-host filter is enabled (default ON) and the allowlist is empty
 *     And the resolver is driven by $GLOBALS['pfb_test_resolve_map']
 */
#[CoversFunction('pfb_log_feed_host_reject')]
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_update_check')]
#[CoversFunction('pfb_feed_host_allowed')]
#[CoversFunction('pfb_feed_filter_enabled')]
final class PfbDownloadEntryVettingSkipLogTest extends TestCase
{
	/** @var string[] temp files to remove in tearDown */
	private array $tmpfiles = [];

	/** @var array<string,array{bool,mixed}> saved $GLOBALS['pfb'] keys (key => [existed, value]) */
	private array $saved = [];

	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_resolve_map'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		$this->clearLocalNetworks();
		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'cron_update'] as $k) {
			$this->saved[$k] = [array_key_exists($k, $GLOBALS['pfb'] ?? []), $GLOBALS['pfb'][$k] ?? null];
		}
		// A stray 'runlog_active' from an earlier test must not mirror our writes
		// into a third file this test never provisions.
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['config'], $GLOBALS['pfb_test_resolve_map'], $GLOBALS['pfb_test_configured_ips']);
		$this->clearLocalNetworks();
		foreach ($this->saved as $k => [$existed, $value]) {
			if (!$existed) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $value;
			}
		}
		foreach ($this->tmpfiles as $f) {
			if (is_file($f)) {
				$this->assertTrue(unlink($f), "failed to remove temp file {$f}");
			}
		}
		$this->tmpfiles = [];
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
		$this->clearLocalNetworks();
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['pfb_test_interfaces_with_gateway'] = [];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = [];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8:100:1::1'];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['lan' => '64'];
	}

	private function tempFile(string $prefix): string
	{
		$path = tempnam(sys_get_temp_dir(), $prefix);
		$this->assertNotFalse($path, "could not create temp file for {$prefix}");
		$this->tmpfiles[] = $path;
		return $path;
	}

	/**
	 * Entry vetting rejects an internal-resolving feed host -- the guard's OWN
	 * verdict is the reason pfb_filter() failed. The MAIN log now carries
	 * "[ header ] <reason> -- skipped" in addition to the pre-existing bare
	 * "\n Failed" -- proving the new line, not merely that something failed
	 * (pre-#811 code never wrote this line to the main log).
	 */
	public function testInternalHostRejectionLogsHeaderScopedSkipLineToMainLog(): void
	{
		// Given a host that resolves to a non-public, non-allowlisted address.
		$GLOBALS['pfb_test_resolve_map']['internal.entry.vet.'] = [
			['type' => 'A', 'data' => '10.20.30.40'],
		];
		$log = $this->tempFile('pfb_download_entry_log_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['errlog'] = $this->tempFile('pfb_download_entry_errlog_');

		// When pfb_download() is called on that URL (a plain remote format, so
		// entry vetting takes the PFB_FILTER_URL elseif branch).
		$result = pfb_download(new PfbDownloadRequest(
			listUrl: 'https://internal.entry.vet/list.txt',
			downloadPath: '/tmp/pfb_entry_vet_test',
			flex: FALSE,
			header: 'entryvettest',
			format: '',
			logType: 2,
			versionType: '',
			timeout: 300,
			type: '',
			username: '',
			password: '',
			sourceInterface: FALSE,
			extraHeaders: array(),
		));

		// Then the download is refused ...
		$this->assertFalse($result->success, 'pfb_download must refuse a URL rejected at entry vetting');

		// ... and the MAIN log carries the header-scoped, reason-bearing skip
		// line (issue #811), alongside the pre-existing bare failure line.
		$logged = (string) file_get_contents($log);
		$this->assertStringContainsString(
			"[ entryvettest ] feed host resolves to a non-permitted address \xe2\x80\x94 skipped",
			$logged,
			"expected the header-scoped skip line in the main log, got <{$logged}>"
		);
		$this->assertStringContainsString(
			'Failed',
			$logged,
			'the pre-existing bare failure line must stay untouched'
		);
	}

	/**
	 * Entry vetting rejects the URL for an UNRELATED reason (a disallowed URL
	 * scheme) while the host itself resolves to a PUBLIC address the guard
	 * would allow: the guard-specific skip line must NOT appear -- proving the
	 * new logging is scoped to the guard's OWN verdict, not "pfb_filter
	 * rejected for any reason".
	 */
	public function testEntryRejectionForOtherReasonWithPublicHostLogsNoSkipLine(): void
	{
		// Given a host that resolves to a public address.
		$GLOBALS['pfb_test_resolve_map']['public.entry.vet.'] = [
			['type' => 'A', 'data' => '203.0.113.20'],
		];
		$log = $this->tempFile('pfb_download_entry_log_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['errlog'] = $this->tempFile('pfb_download_entry_errlog_');

		// When pfb_download() is called with a disallowed scheme (gopher) --
		// pfb_filter() rejects on the scheme check, before ever consulting the
		// feed-host guard for its own verdict.
		$result = pfb_download(new PfbDownloadRequest(
			listUrl: 'gopher://public.entry.vet/list.txt',
			downloadPath: '/tmp/pfb_entry_vet_test2',
			flex: FALSE,
			header: 'entryvettest2',
			format: '',
			logType: 2,
			versionType: '',
			timeout: 300,
			type: '',
			username: '',
			password: '',
			sourceInterface: FALSE,
			extraHeaders: array(),
		));

		// Then the download is refused ...
		$this->assertFalse($result->success, 'pfb_download must refuse an invalid-scheme URL');

		// ... but the main log carries NO guard skip line -- the guard itself
		// would have allowed this host, so #811's re-check must not fire.
		$logged = (string) file_get_contents($log);
		$this->assertStringNotContainsString(
			'skipped',
			$logged,
			"expected NO guard skip line for a public host rejected on an unrelated ground, got <{$logged}>"
		);
		$this->assertStringContainsString(
			'Failed',
			$logged,
			'the pre-existing bare failure line must still fire'
		);
	}

	/**
	 * Entry vetting rejects the URL for an UNRELATED reason (a disallowed URL
	 * scheme) while the host resolves INTERNALLY -- the combination that could
	 * misattribute the rejection to the SSRF guard: pfb_filter() failed on the
	 * scheme check (it never consulted the guard), yet a bare guard re-check
	 * would also reject this host. The skip line must NOT appear -- the helper
	 * only speaks for the guard when the URL would have reached it (the scheme
	 * gate mirrors pfb_filter()'s allow-list).
	 */
	public function testEntryRejectionOnSchemeWithInternalHostLogsNoSkipLine(): void
	{
		// Given a host that resolves to a non-public, non-allowlisted address.
		$GLOBALS['pfb_test_resolve_map']['internal.scheme.vet.'] = [
			['type' => 'A', 'data' => '10.20.30.43'],
		];
		$log = $this->tempFile('pfb_download_entry_log_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['errlog'] = $this->tempFile('pfb_download_entry_errlog_');

		// When pfb_download() is called with a disallowed scheme on that host --
		// pfb_filter() rejects on the scheme check, never reaching the guard.
		$result = pfb_download(new PfbDownloadRequest(
			listUrl: 'gopher://internal.scheme.vet/list.txt',
			downloadPath: '/tmp/pfb_entry_vet_test3',
			flex: FALSE,
			header: 'entryvettest3',
			format: '',
			logType: 2,
			versionType: '',
			timeout: 300,
			type: '',
			username: '',
			password: '',
			sourceInterface: FALSE,
			extraHeaders: array(),
		));

		// Then the download is refused ...
		$this->assertFalse($result->success, 'pfb_download must refuse an invalid-scheme URL');

		// ... and the main log carries NO guard skip line even though the host
		// is internal -- the guard was not why vetting failed.
		$logged = (string) file_get_contents($log);
		$this->assertStringNotContainsString(
			'skipped',
			$logged,
			"expected NO guard skip line when the scheme check, not the guard, rejected; got <{$logged}>"
		);
		$this->assertStringContainsString(
			'Failed',
			$logged,
			'the pre-existing bare failure line must still fire'
		);
	}

	/**
	 * Helper-direct (the #811 live fixup): pfb_log_feed_host_reject() is what
	 * every entry-reject site calls -- including pfb_update_check(). An
	 * internal-resolving URL logs the exact
	 * header-scoped, reason-bearing line at the caller's logtype.
	 */
	public function testHelperLogsHeaderScopedSkipLineForInternalHost(): void
	{
		// Given a host that resolves to a non-public, non-allowlisted address.
		$GLOBALS['pfb_test_resolve_map']['internal.helper.vet.'] = [
			['type' => 'A', 'data' => '10.20.30.41'],
		];
		$log = $this->tempFile('pfb_helper_log_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['errlog'] = $this->tempFile('pfb_helper_errlog_');

		// When the helper runs at logtype 1 (pfb_update_check's logtype).
		pfb_log_feed_host_reject('http://internal.helper.vet/list.txt', 'helpervettest', 1);

		// Then the main log carries the exact header-scoped skip line.
		$logged = (string) file_get_contents($log);
		$this->assertStringContainsString(
			"[ helpervettest ] feed host resolves to a non-permitted address \xe2\x80\x94 skipped",
			$logged,
			"expected the header-scoped skip line in the main log, got <{$logged}>"
		);
	}

	public function testUpdateCheckInvalidUrlLogsAndReturnsBeforeDownload(): void
	{
		$GLOBALS['pfb_test_resolve_map']['public.update.check.'] = [
			['type' => 'A', 'data' => '203.0.113.22'],
		];
		$log = $this->tempFile('pfb_update_check_log_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['errlog'] = $this->tempFile('pfb_update_check_errlog_');
		$GLOBALS['pfb']['cron_update'] = TRUE;

		pfb_update_check(
			'updatechecktest',
			'gopher://public.update.check/list.txt',
			sys_get_temp_dir(),
			sys_get_temp_dir(),
			FALSE,
			'',
			'_v4',
			FALSE
		);

		$logged = (string) file_get_contents($log);
		$this->assertFalse($GLOBALS['pfb']['cron_update'], 'invalid URL must leave cron_update disabled');
		$this->assertStringContainsString('[ updatechecktest ]', $logged);
		$this->assertStringContainsString('Invalid URL. Terminating Download!', $logged);
	}

	/**
	 * Helper-direct negative: a URL whose host the guard ALLOWS (public) logs
	 * nothing -- the helper reports the guard's own verdict, never a blanket
	 * "vetting failed" message.
	 */
	public function testHelperLogsNothingForPublicHost(): void
	{
		// Given a host that resolves to a public address.
		$GLOBALS['pfb_test_resolve_map']['public.helper.vet.'] = [
			['type' => 'A', 'data' => '203.0.113.21'],
		];
		$log = $this->tempFile('pfb_helper_log_');
		$GLOBALS['pfb']['log'] = $log;

		// When the helper runs.
		pfb_log_feed_host_reject('http://public.helper.vet/list.txt', 'helpervettest2', 1);

		// Then nothing is logged.
		$this->assertSame(
			'',
			(string) file_get_contents($log),
			'a guard-allowed host must log no skip line'
		);
	}

	/**
	 * Helper-direct negative: with the feed-host filter toggled OFF the helper
	 * is a no-op even for an internal-resolving host -- the guard is opt-out,
	 * and the skip line must follow the same toggle as the gates it mirrors.
	 */
	public function testHelperLogsNothingWhenFilterDisabled(): void
	{
		// Given an internal-resolving host but the filter toggled OFF.
		$GLOBALS['pfb_test_resolve_map']['internal.helper.off.'] = [
			['type' => 'A', 'data' => '10.20.30.42'],
		];
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$log = $this->tempFile('pfb_helper_log_');
		$GLOBALS['pfb']['log'] = $log;

		// When the helper runs.
		pfb_log_feed_host_reject('http://internal.helper.off/list.txt', 'helpervettest3', 1);

		// Then nothing is logged (filter off => no guard, no line).
		$this->assertSame(
			'',
			(string) file_get_contents($log),
			'the skip line must not fire with the feed-host filter disabled'
		);
	}

	/** A host on the LAN's global IPv6 network is the same refusal the helper already logs. */
	public function testHelperLogsHeaderScopedSkipLineForLanGlobalIpv6Host(): void
	{
		$this->seedLan();
		$GLOBALS['pfb_test_resolve_map']['lan.helper.vet.'] = [
			['type' => 'AAAA', 'data' => '2001:db8:100:1::2'],
		];
		$log = $this->tempFile('pfb_helper_log_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['errlog'] = $this->tempFile('pfb_helper_errlog_');

		pfb_log_feed_host_reject('http://lan.helper.vet/list.txt', 'helpervettest', 1);

		$logged = (string) file_get_contents($log);
		$this->assertStringContainsString(
			"[ helpervettest ] feed host resolves to a non-permitted address \xe2\x80\x94 skipped",
			$logged,
			"a host on a network behind the firewall must log the skip line, got <{$logged}>"
		);
	}
}
