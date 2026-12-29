<?php

declare(strict_types=1);

require_once __DIR__ . '/FeedLocalNetworkTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5304 — an RSync feed ignores its group's cURL Interface.
 *
 * The group setting "Download every feed in this group through this interface"
 * reaches cURL as CURLOPT_INTERFACE, which binds the connection to that
 * interface's address of the destination's family. The rsync transfer must
 * connect from the same address (rsync --address); with the interface left at
 * Default, the command stays as it was. When the interface has no address of
 * the family the feed host uses, the feed fails and keeps its list rather than
 * leaving by the default route.
 *
 * Every row drives the REAL pfb_download() rsync branch against an rsync double
 * (a sh script injected through $pfb['rsync_bin'], as RsyncMemoryLimitTest
 * does) that records the arguments it was given. The feed host is resolved
 * through the test resolver, so the feed-host guard pins the address the
 * transfer connects to, as on a firewall with the default settings.
 */
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_rsync_transfer_cmd')]
final class RsyncSourceInterfaceTest extends TestCase
{
	use FeedLocalNetworkTrait;

	private const IFACE = 'ovpnc1';

	private const IFACE_V4 = '10.8.0.2';

	private const IFACE_V6 = '2001:db8:8::2';

	private const FEED_V4 = '203.0.113.10';

	private const FEED_V6 = '2001:db8:1::10';

	private string $workdir = '';

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var list<string> fixture globals this test sets */
	private const FIXTURE_GLOBALS = ['config', 'pfb_test_resolve_map', 'pfb_test_configured_ips',
		'pfb_test_find_interface_ip', 'pfb_test_find_interface_ipv6'];

	/** @var array<string,mixed> saved fixture globals (absent key = was unset) */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->clearLocalNetworks();
		$workdir = tempnam(sys_get_temp_dir(), 'pfbrsi');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (self::FIXTURE_GLOBALS as $g) {
			if (array_key_exists($g, $GLOBALS)) {
				$this->savedGlobals[$g] = $GLOBALS[$g];
			}
		}
		$GLOBALS['config']                      = [];
		$GLOBALS['pfb_test_configured_ips']     = [];
		$GLOBALS['pfb_test_resolve_map']        = [
			'v4.feeds.example.'   => [['type' => 'A', 'data' => self::FEED_V4]],
			'v6.feeds.example.'   => [['type' => 'AAAA', 'data' => self::FEED_V6]],
		];
		$GLOBALS['pfb_test_find_interface_ip']   = [self::IFACE => self::IFACE_V4];
		$GLOBALS['pfb_test_find_interface_ipv6'] = [self::IFACE => self::IFACE_V6];

		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active', 'dbdir', 'mime_types', 'timeout', 'rsync_bin'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']        = "{$workdir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']     = "{$workdir}/error.log";
		$GLOBALS['pfb']['pnow']       = 'now';
		$GLOBALS['pfb']['dbdir']      = $workdir;
		$GLOBALS['pfb']['mime_types'] = $GLOBALS['pfb_shipped_mime_types'] ?? [];
		$GLOBALS['pfb']['timeout']    = $GLOBALS['pfb_test_timeout'];
		$GLOBALS['pfb']['rsync_bin']  = "{$workdir}/rsync-double.sh";

		putenv("PFB_RSYNC_MARK={$workdir}/double");
		$this->writeDouble("{$workdir}/rsync-double.sh");
	}

	protected function tearDown(): void
	{
		putenv('PFB_RSYNC_MARK');
		foreach ($this->saved as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach (self::FIXTURE_GLOBALS as $g) {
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
		$this->workdir = '';
		$this->clearLocalNetworks();
	}

	/** The double records its arguments, one per line, and lands a small plain-text body at the last one. */
	private function writeDouble(string $path): void
	{
		$script = <<<'SH'
#!/bin/sh
# Test double for the rsync feed transfer (issue #5304).
printf '%s\n' "$@" > "${PFB_RSYNC_MARK}.args"
for dst in "$@"; do :; done
dd if=/dev/zero bs=1024 count=2 2>/dev/null | tr '\0' 'A' > "$dst" || exit 23
SH;
		$this->assertNotFalse(file_put_contents($path, $script), 'the rsync double must be writable');
		$this->assertTrue(chmod($path, 0755));
	}

	private function logText(): string
	{
		return (string) @file_get_contents((string) $GLOBALS['pfb']['log']);
	}

	private function fetch(string $listUrl, string|false $sourceInterface, string $format = 'rsync'): PfbDownloadResult
	{
		return pfb_download(new PfbDownloadRequest(
			listUrl: $listUrl,
			downloadPath: "{$this->workdir}/feed",
			flex: FALSE,
			header: 'RsyncIface',
			format: $format,
			logType: 1,
			versionType: '',
			timeout: 30,
			type: '',
			username: '',
			password: '',
			sourceInterface: $sourceInterface,
			extraHeaders: array(),
		));
	}

	/**
	 * The arguments the double received, without the destination path.
	 *
	 * @return list<string>
	 */
	private function rsyncArgs(): array
	{
		$this->assertFileExists("{$this->workdir}/double.args",
			"the site must spawn the injected rsync double through the \$pfb['rsync_bin'] seam; log: " . $this->logText());
		$args = explode("\n", rtrim((string) file_get_contents("{$this->workdir}/double.args"), "\n"));
		$this->assertSame("{$this->workdir}/feed.raw", array_pop($args), 'the last argument must be the destination');
		return $args;
	}

	/**
	 * Scenario: a group with an interface, an IPv4 feed host, host::module form.
	 *
	 * Given a group whose cURL Interface has an IPv4 and an IPv6 address
	 * When an RSync feed whose host resolves to an IPv4 address is fetched
	 * Then rsync connects from the interface's IPv4 address, and the feed is published.
	 */
	public function test_an_ipv4_feed_host_is_reached_from_the_interface_ipv4_address(): void
	{
		$result = $this->fetch('v4.feeds.example::feeds/list.txt', self::IFACE);

		$this->assertSame(['--timeout=5', '--address=' . self::IFACE_V4, self::FEED_V4 . '::feeds/list.txt'],
			$this->rsyncArgs(), 'rsync must leave from the group interface\'s IPv4 address');
		$this->assertTrue($result->success, 'the feed must still be published; log: ' . $this->logText());
		$this->assertStringContainsString('will be downloaded via interface: ' . self::IFACE, $this->logText(),
			'the log must say which interface the feed used, as for a cURL download');
	}

	/**
	 * Scenario: a group with an interface, an IPv6 feed host.
	 *
	 * Given a group whose cURL Interface has an IPv4 and an IPv6 address
	 * When an RSync feed whose host resolves only to an IPv6 address is fetched
	 * Then rsync connects from the interface's IPv6 address.
	 */
	public function test_an_ipv6_feed_host_is_reached_from_the_interface_ipv6_address(): void
	{
		$result = $this->fetch('rsync://v6.feeds.example/feeds/list.txt', self::IFACE);

		$this->assertSame(['--timeout=5', '--address=' . self::IFACE_V6, 'rsync://[' . self::FEED_V6 . ']/feeds/list.txt'],
			$this->rsyncArgs(), 'rsync must leave from the group interface\'s IPv6 address');
		$this->assertTrue($result->success, 'the feed must still be published; log: ' . $this->logText());
	}

	/**
	 * Scenario: the interface has no address of the feed host's family.
	 *
	 * Given a published list from an earlier update, and a group whose cURL
	 *   Interface has an IPv4 address only
	 * When an RSync feed whose host resolves only to an IPv6 address is fetched
	 * Then no rsync runs, the fetch fails with a log line naming the interface,
	 *   and the earlier list stays.
	 */
	public function test_an_interface_without_an_address_of_the_feed_family_fails_and_the_feed_keeps_its_list(): void
	{
		$GLOBALS['pfb_test_find_interface_ipv6'] = [];
		$prior = "{$this->workdir}/feed.orig";
		file_put_contents($prior, 'prior-good');

		$result = $this->fetch('rsync://v6.feeds.example/feeds/list.txt', self::IFACE);

		$this->assertFalse($result->success, 'the feed must not be fetched by another route; log: ' . $this->logText());
		$this->assertFileDoesNotExist("{$this->workdir}/double.args", 'no rsync may run without the interface\'s address');
		$this->assertStringContainsString(self::IFACE . ' has no IPv6 address', $this->logText(),
			'the log must say why the feed was not fetched');
		$this->assertSame('prior-good', (string) file_get_contents($prior), 'the feed must keep the list it published before');
	}

	/**
	 * Scenario: the feed-host guard is off, so the host name reaches rsync as written.
	 *
	 * Given General setting 'pfb_feed_internal_filter' off
	 * When an RSync feed named by a host name with an IPv4 address is fetched in
	 *   a group with an interface that has both families, and again with one that
	 *   has IPv6 only
	 * Then rsync connects from the interface's IPv4 address in the first case;
	 *   in the second no rsync runs (an IPv6 source address would make rsync skip
	 *   every IPv4 address of the host) and the fetch fails with a log line.
	 */
	public function test_with_the_feed_host_guard_off_a_host_name_with_an_ipv4_address_needs_the_interface_ipv4_address(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$url = 'rsync://v4.feeds.example/feeds/list.txt';

		$this->fetch($url, self::IFACE);
		$this->assertSame(['--timeout=5', '--address=' . self::IFACE_V4, $url], $this->rsyncArgs(),
			'a host name must be reached from the interface\'s IPv4 address when it has one');

		unlink("{$this->workdir}/double.args");
		$GLOBALS['pfb_test_find_interface_ip'] = [];
		$this->assertFalse($this->fetch($url, self::IFACE)->success, 'log: ' . $this->logText());
		$this->assertFileDoesNotExist("{$this->workdir}/double.args", 'no rsync may run from the wrong family');
		$this->assertStringContainsString(self::IFACE . ' has no IPv4 address', $this->logText());
	}

	/**
	 * Scenario: a host::module feed whose host has only IPv6 addresses.
	 *
	 * Given a group whose cURL Interface has an IPv4 and an IPv6 address
	 * When an RSync feed in host::module form whose host resolves only to an
	 *   IPv6 address is fetched
	 * Then the pinned address is bracketed, so rsync reads it as host and module,
	 *   and rsync connects from the interface's IPv6 address.
	 */
	public function test_a_host_module_feed_pinned_to_ipv6_is_bracketed_and_reached_from_the_interface_ipv6_address(): void
	{
		$this->fetch('v6.feeds.example::feeds/list.txt', self::IFACE);

		$this->assertSame(['--timeout=5', '--address=' . self::IFACE_V6, '[' . self::FEED_V6 . ']::feeds/list.txt'],
			$this->rsyncArgs(), 'an IPv6 host in host::module form must be bracketed');
	}

	/**
	 * Scenario: the feed-host guard is off and the host name has only IPv6 addresses.
	 *
	 * Given General setting 'pfb_feed_internal_filter' off, and a group whose
	 *   cURL Interface has an IPv4 and an IPv6 address
	 * When an RSync feed named by a host name with only an AAAA record is fetched
	 * Then rsync connects from the interface's IPv6 address, the family of the
	 *   name's first address, as with the guard on.
	 */
	public function test_with_the_feed_host_guard_off_a_host_name_takes_the_family_of_its_first_address(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$url = 'rsync://v6.feeds.example/feeds/list.txt';

		$this->fetch($url, self::IFACE);
		$this->assertSame(['--timeout=5', '--address=' . self::IFACE_V6, $url], $this->rsyncArgs(),
			'a name with only IPv6 addresses must be reached from the interface\'s IPv6 address');
	}

	/**
	 * Scenario: the interface has no address, or only the unspecified one, of an IPv4 feed host's family.
	 *
	 * Given a group whose cURL Interface has no IPv4 address, and then one that
	 *   reports 0.0.0.0
	 * When an RSync feed whose host resolves to an IPv4 address is fetched
	 * Then no rsync runs and the fetch fails both times.
	 */
	public function test_an_interface_without_a_usable_ipv4_address_fails_an_ipv4_feed(): void
	{
		foreach (['no address' => null, 'unspecified address' => '0.0.0.0'] as $case => $v4) {
			$GLOBALS['pfb_test_find_interface_ip'] = [self::IFACE => $v4];

			$result = $this->fetch('rsync://v4.feeds.example/feeds/list.txt', self::IFACE);

			$this->assertFalse($result->success, "{$case}: the feed must not be fetched by another route; log: " . $this->logText());
			$this->assertFileDoesNotExist("{$this->workdir}/double.args", "{$case}: no rsync may run");
			$this->assertStringContainsString(self::IFACE . ' has no IPv4 address', $this->logText(), $case);
		}
	}

	/**
	 * Scenario: the interface reports the unspecified IPv6 address.
	 *
	 * Given a group whose cURL Interface reports :: as its IPv6 address
	 * When an RSync feed whose host resolves only to an IPv6 address is fetched
	 * Then no rsync runs (:: would bind the wildcard) and the fetch fails.
	 */
	public function test_an_interface_reporting_the_unspecified_ipv6_address_fails_an_ipv6_feed(): void
	{
		$GLOBALS['pfb_test_find_interface_ipv6'] = [self::IFACE => '::'];

		$result = $this->fetch('rsync://v6.feeds.example/feeds/list.txt', self::IFACE);

		$this->assertFalse($result->success, 'the feed must not be fetched by another route; log: ' . $this->logText());
		$this->assertFileDoesNotExist("{$this->workdir}/double.args", 'no rsync may run from the wildcard address');
		$this->assertStringContainsString(self::IFACE . ' has no IPv6 address', $this->logText());
	}

	/**
	 * Scenario: a group left at Default.
	 *
	 * Given a group whose cURL Interface is Default
	 * When an RSync feed is fetched
	 * Then the rsync command carries no source address, as before.
	 */
	public function test_a_group_left_at_default_runs_rsync_without_a_source_address(): void
	{
		$result = $this->fetch('rsync://v4.feeds.example/feeds/list.txt', FALSE);

		$this->assertSame(['--timeout=5', 'rsync://' . self::FEED_V4 . '/feeds/list.txt'], $this->rsyncArgs(),
			'a Default group must keep normal routing');
		$this->assertTrue($result->success, 'log: ' . $this->logText());
	}

	/**
	 * Entry vetting sees a public address. The rsync branch then sees a host on the LAN's global IPv6 network.
	 *
	 * @return array{0: int, 1: PfbDownloadResult}
	 */
	private function fetchLanOnLaterLookup(string $listUrl): array
	{
		$this->seedLan();
		$lookups = 0;
		$GLOBALS['pfb_test_resolve_map']['lan.feeds.example.'] = function () use (&$lookups): array {
			$lookups++;
			return [['type' => 'AAAA', 'data' => $lookups <= 2 ? '203.0.113.50' : '2001:db8:100:1::2']];
		};
		$result = $this->fetch($listUrl, FALSE);
		return [$lookups, $result];
	}

	/** host::module whose later answer is on the LAN is refused, and rsync is not started. */
	public function test_a_lan_global_ipv6_host_is_refused_for_host_module_without_starting_rsync(): void
	{
		[$lookups, $result] = $this->fetchLanOnLaterLookup('lan.feeds.example::feeds/list.txt');

		$this->assertGreaterThan(2, $lookups, 'the rsync branch must resolve the host again after entry vetting');
		$this->assertFileDoesNotExist(
			"{$this->workdir}/double.args",
			'rsync must not start for a host on a network behind the firewall; log: ' . $this->logText()
		);
		$this->assertFalse($result->success, 'log: ' . $this->logText());
		$this->assertStringContainsString('feed host resolves to a non-permitted address', $this->logText());
	}

	/** rsync:// whose later answer is on the LAN is refused, and rsync is not started. */
	public function test_a_lan_global_ipv6_host_is_refused_for_an_rsync_url_without_starting_rsync(): void
	{
		[$lookups, $result] = $this->fetchLanOnLaterLookup('rsync://lan.feeds.example/feeds/list.txt');

		$this->assertGreaterThan(2, $lookups, 'the rsync branch must resolve the host again after entry vetting');
		$this->assertFileDoesNotExist(
			"{$this->workdir}/double.args",
			'rsync must not start for a host on a network behind the firewall; log: ' . $this->logText()
		);
		$this->assertFalse($result->success, 'log: ' . $this->logText());
		$this->assertStringContainsString('feed host resolves to a non-permitted address', $this->logText());
	}

	/**
	 * The name answers an unlisted LAN address and an exceptions-list address. The rsync source is the latter.
	 *
	 * @return list<string>
	 */
	private function fetchPinnedToExceptionsList(string $listUrl): array
	{
		$this->seedLan();
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode('10.4.5.6'));
		$GLOBALS['pfb_test_resolve_map']['lan.feeds.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8:100:1::2'],
			['type' => 'A', 'data' => '10.4.5.6'],
		];
		$result = $this->fetch($listUrl, FALSE);
		$this->assertTrue($result->success, 'log: ' . $this->logText());
		return $this->rsyncArgs();
	}

	/** host::module is pinned to the exceptions-list address, ahead of the unlisted LAN address. */
	public function test_an_exceptions_list_address_is_the_rsync_source_for_host_module(): void
	{
		$this->assertSame(
			['--timeout=5', '10.4.5.6::feeds/list.txt'],
			$this->fetchPinnedToExceptionsList('lan.feeds.example::feeds/list.txt'),
			'the rsync source must be the exceptions-list address'
		);
	}

	/** rsync:// is pinned to the exceptions-list address, ahead of the unlisted LAN address. */
	public function test_an_exceptions_list_address_is_the_rsync_source_for_an_rsync_url(): void
	{
		$this->assertSame(
			['--timeout=5', 'rsync://10.4.5.6/feeds/list.txt'],
			$this->fetchPinnedToExceptionsList('rsync://lan.feeds.example/feeds/list.txt'),
			'the rsync source must be the exceptions-list address'
		);
	}

	/** A then AAAA, so a pick of the last address is not the first the interface can use. */
	private function useDualStack(): void
	{
		$GLOBALS['pfb_test_resolve_map']['dual.feeds.example.'] = [
			['type' => 'A', 'data' => self::FEED_V4],
			['type' => 'AAAA', 'data' => self::FEED_V6],
		];
	}

	/**
	 * Issue #5324. The name's first address is IPv4. The interface has both families,
	 * so the feed still uses that first address, not the later AAAA.
	 */
	public function test_a_dual_stack_name_on_an_interface_with_both_families_uses_the_first_address(): void
	{
		$this->useDualStack();

		$result = $this->fetch('rsync://dual.feeds.example/feeds/list.txt', self::IFACE);

		$this->assertTrue($result->success, 'log: ' . $this->logText());
		$this->assertSame(
			['--timeout=5', '--address=' . self::IFACE_V4, 'rsync://' . self::FEED_V4 . '/feeds/list.txt'],
			$this->rsyncArgs(),
			'the first address whose family the interface has is the IPv4 one'
		);
	}

	/**
	 * Issue #5324. A then AAAA, and the interface has only IPv6. The feed is pinned to
	 * the AAAA and rsync leaves from the interface's IPv6 address.
	 */
	public function test_a_dual_stack_name_on_an_ipv6_only_interface_is_pinned_to_ipv6(): void
	{
		$this->useDualStack();
		$GLOBALS['pfb_test_find_interface_ip'] = [];

		$result = $this->fetch('rsync://dual.feeds.example/feeds/list.txt', self::IFACE);

		$this->assertTrue($result->success, 'log: ' . $this->logText());
		$this->assertSame(
			['--timeout=5', '--address=' . self::IFACE_V6, 'rsync://[' . self::FEED_V6 . ']/feeds/list.txt'],
			$this->rsyncArgs(),
			'the AAAA is the first address the IPv6-only interface can use'
		);
	}

	/**
	 * Issue #5324. With Block Private-Address off the host name is not replaced. The
	 * interface has only IPv6, so rsync still leaves from that address.
	 */
	public function test_with_the_guard_off_a_dual_stack_name_on_an_ipv6_only_interface_uses_ipv6(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$this->useDualStack();
		$GLOBALS['pfb_test_find_interface_ip'] = [];
		$url = 'rsync://dual.feeds.example/feeds/list.txt';

		$result = $this->fetch($url, self::IFACE);

		$this->assertTrue($result->success, 'log: ' . $this->logText());
		$this->assertSame(['--timeout=5', '--address=' . self::IFACE_V6, $url], $this->rsyncArgs(),
			'the host name stays, and rsync leaves from the interface IPv6 address');
	}

	/**
	 * Issue #5324. One refused address refuses the host. A later AAAA on an IPv6-only
	 * interface does not get the connection.
	 */
	public function test_a_refused_address_still_refuses_a_dual_stack_host_on_an_ipv6_only_interface(): void
	{
		$GLOBALS['pfb_test_find_interface_ip'] = [];
		$GLOBALS['pfb_test_resolve_map']['dual.feeds.example.'] = [
			['type' => 'A', 'data' => '10.1.2.3'],
			['type' => 'AAAA', 'data' => self::FEED_V6],
		];

		$result = $this->fetch('rsync://dual.feeds.example/feeds/list.txt', self::IFACE);

		$this->assertFalse($result->success, 'log: ' . $this->logText());
		$this->assertFileDoesNotExist("{$this->workdir}/double.args", 'rsync must not run for a refused address');
		$this->assertStringContainsString('feed host resolves to a non-permitted address', $this->logText());
	}

	/**
	 * Issue #5324. A local address is waived only by an allowlisted one. Of those, the
	 * pin is the first whose family the IPv6-only interface has.
	 */
	public function test_a_waived_local_address_pins_the_allowlisted_address_the_interface_can_use(): void
	{
		$this->seedLan();
		$GLOBALS['pfb_test_find_interface_ip'] = [];
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist',
			base64_encode("10.4.5.6\n" . self::FEED_V6));
		$GLOBALS['pfb_test_resolve_map']['dual.feeds.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8:100:1::2'],
			['type' => 'A', 'data' => '10.4.5.6'],
			['type' => 'AAAA', 'data' => self::FEED_V6],
		];

		$result = $this->fetch('rsync://dual.feeds.example/feeds/list.txt', self::IFACE);

		$this->assertTrue($result->success, 'log: ' . $this->logText());
		$this->assertSame(
			['--timeout=5', '--address=' . self::IFACE_V6, 'rsync://[' . self::FEED_V6 . ']/feeds/list.txt'],
			$this->rsyncArgs(),
			'the pin stays on the exceptions list, and it is the address the interface can use'
		);
	}

	/** Issue #5324: a web download takes the address of a family that the interface has, here with a listener on the other one. */
	public function test_a_web_feed_of_a_dual_stack_name_does_not_connect_to_the_family_the_interface_lacks(): void
	{
		$listener = stream_socket_server('tcp://127.0.0.1:0');
		$this->assertIsResource($listener);
		$port = (int) substr((string) strrchr((string) stream_socket_get_name($listener, FALSE), ':'), 1);
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode("127.0.0.1\n::1"));
		$GLOBALS['pfb_test_resolve_map']['dual.feeds.example.'] = [
			['type' => 'A', 'data' => '127.0.0.1'],
			['type' => 'A', 'data' => self::FEED_V4],	// a name of only loopback addresses is read as a local file
			['type' => 'AAAA', 'data' => '::1'],
		];
		$GLOBALS['pfb_test_find_interface_ip']   = ['lo' => ''];
		$GLOBALS['pfb_test_find_interface_ipv6'] = ['lo' => '::1'];	// cURL binds to it, so it has to exist here

		$this->assertFalse($this->fetch("http://dual.feeds.example:{$port}/list", 'lo', 'auto')->success);

		$this->assertStringContainsString('will be downloaded via interface: lo', $this->logText(), 'the download was tried');
		$waiting = [$listener];
		$none    = NULL;
		$this->assertSame(0, stream_select($waiting, $none, $none, 0), 'no connection to the IPv4 address');
		fclose($listener);
	}
}
