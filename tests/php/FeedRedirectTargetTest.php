<?php

declare(strict_types=1);

require_once __DIR__ . '/FeedLocalNetworkTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_feed_redirect_target() / pfb_resolve_relative_url() — the per-hop decision a
 * feed download makes when a server returns an HTTP 3xx redirect. The redirect
 * target host is re-vetted by the feed-host guard before being followed, so a
 * redirect cannot send the fetch to a non-permitted address. A relative Location is
 * resolved against the URL it was returned from.
 *
 * Scenario: a redirect must be followed only to a routable public address, and the
 * caller re-pins the connection to the freshly vetted IP.
 *   Background:
 *     Given the internal-address allowlist is empty (secure default)
 *     And the resolver is driven by $GLOBALS['pfb_test_resolve_map']
 */
#[CoversFunction('pfb_feed_redirect_target')]
#[CoversFunction('pfb_resolve_relative_url')]
#[CoversFunction('pfb_feed_host_allowed')]
#[CoversFunction('pfb_feed_host_literal_reason')]
final class FeedRedirectTargetTest extends TestCase
{
	use FeedLocalNetworkTrait;

	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_resolve_map'] = [];
		$this->clearLocalNetworks();
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['config'], $GLOBALS['pfb_test_resolve_map']);
		$this->clearLocalNetworks();
	}

	/** Issue #5324: a hop is pinned to an address of a family that the cURL Interface has. */
	public function testARedirectIsPinnedToAFamilyOfTheInterface(): void
	{
		$saved = [$GLOBALS['pfb_test_find_interface_ip'] ?? NULL, $GLOBALS['pfb_test_find_interface_ipv6'] ?? NULL];
		$GLOBALS['pfb_test_resolve_map']['next.example.'] = [
			['type' => 'A', 'data' => '203.0.113.5'],
			['type' => 'AAAA', 'data' => '2001:db8:1::5'],
		];
		$GLOBALS['pfb_test_find_interface_ip']   = ['ovpnc1' => ''];
		$GLOBALS['pfb_test_find_interface_ipv6'] = ['ovpnc1' => '2001:db8:8::2'];
		try {
			foreach (['' => '203.0.113.5', 'ovpnc1' => '2001:db8:1::5'] as $interface => $expected) {
				$reason = $pinned = '';
				$next = pfb_feed_redirect_target('https://next.example/list', 'https://feeds.example.com/list', $reason, $pinned, $interface);
				$this->assertIsArray($next, $reason);
				$this->assertSame($expected, $pinned, "interface '{$interface}'");
			}
		} finally {
			foreach (['pfb_test_find_interface_ip', 'pfb_test_find_interface_ipv6'] as $i => $name) {
				if ($saved[$i] === NULL) {
					unset($GLOBALS[$name]);
				} else {
					$GLOBALS[$name] = $saved[$i];
				}
			}
		}
	}

	/** Drive the helper, returning [result, reason, pinned]. */
	private function redirect(string $location, string $current): array
	{
		$reason = '';
		$pinned = '';
		$result = pfb_feed_redirect_target($location, $current, $reason, $pinned);
		return [$result, $reason, $pinned];
	}

	public function testAbsoluteRedirectToPublicHostIsFollowedAndPinned(): void
	{
		// Given the redirect target resolves to a public address
		$GLOBALS['pfb_test_resolve_map']['mirror.example.'] = [
			['type' => 'A', 'data' => '203.0.113.40'],
		];
		// When an absolute Location to that host is evaluated
		[$result, $reason, $pinned] = $this->redirect(
			'https://mirror.example/feed/list.txt',
			'https://feed.example/list.txt'
		);
		// Then the next URL is returned and the vetted public IP is pinned.
		$this->assertIsArray($result);
		$this->assertSame('https://mirror.example/feed/list.txt', $result['url']);
		$this->assertSame('mirror.example', $result['host']);
		$this->assertSame('https', $result['scheme']);
		$this->assertSame(443, $result['port']);
		$this->assertSame('203.0.113.40', $pinned);
		$this->assertSame('', $reason);
	}

	public function testRedirectToInternalHostIsRejected(): void
	{
		// Given the redirect target resolves to an internal address
		$GLOBALS['pfb_test_resolve_map']['internal.example.'] = [
			['type' => 'A', 'data' => '10.0.0.50'],
		];
		// When the redirect is evaluated / Then it is refused (fail-closed) with the
		// neutral guard reason and no pin.
		[$result, $reason, $pinned] = $this->redirect(
			'https://internal.example/secret',
			'https://feed.example/list.txt'
		);
		$this->assertFalse($result);
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
		$this->assertSame('', $pinned);
	}

	public function testRelativeLocationIsResolvedAgainstCurrentUrl(): void
	{
		// Given a public host serving the current URL and an absolute-path Location
		$GLOBALS['pfb_test_resolve_map']['feed.example.'] = [
			['type' => 'A', 'data' => '203.0.113.7'],
		];
		// When a relative ('/v2/list.txt') Location is evaluated against the current URL
		[$result, , $pinned] = $this->redirect('/v2/list.txt', 'https://feed.example/v1/list.txt');
		// Then it resolves to the same host's absolute URL and re-vets that host.
		$this->assertIsArray($result);
		$this->assertSame('https://feed.example/v2/list.txt', $result['url']);
		$this->assertSame('203.0.113.7', $pinned);
	}

	public function testRelativePathLocationIsResolvedAgainstBaseDirectory(): void
	{
		// A bare relative-path Location ('list2.txt') resolves against the directory
		// of the current URL's path.
		$GLOBALS['pfb_test_resolve_map']['feed.example.'] = [
			['type' => 'A', 'data' => '203.0.113.7'],
		];
		[$result, , ] = $this->redirect('list2.txt', 'https://feed.example/dir/list.txt');
		$this->assertIsArray($result);
		$this->assertSame('https://feed.example/dir/list2.txt', $result['url']);
	}

	public function testNonHttpRedirectTargetIsRejected(): void
	{
		// A redirect to a non-http(s) scheme (e.g. file://) is refused.
		[$result, $reason] = $this->redirect('file:///etc/passwd', 'https://feed.example/list.txt');
		$this->assertFalse($result);
		$this->assertSame('feed redirect target is not an http(s) URL', $reason);
	}

	public function testEmptyLocationIsRejected(): void
	{
		[$result, $reason] = $this->redirect('', 'https://feed.example/list.txt');
		$this->assertFalse($result);
		$this->assertSame('feed redirect has no target', $reason);
	}

	/**
	 * A non-ASCII redirect host is handed back in its UTS 46 mapped (ASCII) form,
	 * the string libcurl keys its address lookup on; the URL is rebuilt to match.
	 * The resolver is seeded under the mapped spelling only, as a real resolver
	 * (a bare dns_get_record) has no IDN handling.
	 *
	 * @return array<string,array{0:string,1:string,2:string,3:string}>
	 */
	public static function mappedHostProvider(): array
	{
		return [
			'plain mapped host with port' => ['http://bücher.example:8081/x', 'bücher.example', 'xn--bcher-kva.example', 'http://xn--bcher-kva.example:8081/x'],
			'userinfo, query kept, fragment dropped' => ['http://u:p@bücher.example:8081/x?q=a%20b#f', 'bücher.example', 'xn--bcher-kva.example', 'http://u:p@xn--bcher-kva.example:8081/x?q=a%20b'],
			'trailing dot kept' => ['http://bücher.example.:8081/x', 'bücher.example.', 'xn--bcher-kva.example.', 'http://xn--bcher-kva.example.:8081/x'],
			'ascii trailing dot kept' => ['http://feed.example.:8081/x', 'feed.example.', 'feed.example.', 'http://feed.example.:8081/x'],
			'uppercase lowercased' => ['http://BÜCHER.Example:8081/x', 'BÜCHER.Example', 'xn--bcher-kva.example', 'http://xn--bcher-kva.example:8081/x'],
			'mixed labels, no port' => ['http://ascii.bücher.example/x', 'ascii.bücher.example', 'ascii.xn--bcher-kva.example', 'http://ascii.xn--bcher-kva.example/x'],
			'empty path' => ['http://bücher.example:8081', 'bücher.example', 'xn--bcher-kva.example', 'http://xn--bcher-kva.example:8081'],
			'https scheme kept' => ['https://bücher.example/x', 'bücher.example', 'xn--bcher-kva.example', 'https://xn--bcher-kva.example/x'],
		];
	}

	#[DataProvider('mappedHostProvider')]
	public function testNonAsciiRedirectHostIsReturnedMapped(string $location, string $rawHost, string $mappedHost, string $mappedUrl): void
	{
		$GLOBALS['pfb_test_resolve_map'][rtrim($mappedHost, '.') . '.'] = [
			['type' => 'A', 'data' => '203.0.113.41'],
		];
		[$result, $reason, $pinned] = $this->redirect($location, 'https://feed.example/list.txt');
		$this->assertIsArray($result, "reason: {$reason}");
		$this->assertSame($mappedHost, $result['host']);
		$this->assertSame($mappedUrl, $result['url']);
		$this->assertSame('203.0.113.41', $pinned);
	}

	/** @return array<string,array{0:string}> */
	public static function delimiterMappedHostProvider(): array
	{
		return [
			'fullwidth commercial at' => ["foo\u{FF20}bar.example"],
			'fullwidth solidus after name' => ["example.com\u{FF0F}x.example"],
			'fullwidth solidus after address' => ["10.0.0.1\u{FF0F}24"],
		];
	}

	#[DataProvider('delimiterMappedHostProvider')]
	public function testHostMappingToUrlDelimiterIsRefused(string $rawHost): void
	{
		// The raw spelling resolves; only the mapped form is the problem.
		$GLOBALS['pfb_test_resolve_map']["{$rawHost}."] = [
			['type' => 'A', 'data' => '203.0.113.43'],
		];
		[$result, $reason, $pinned] = $this->redirect("http://{$rawHost}/x", 'https://feed.example/list.txt');
		$this->assertFalse($result);
		$this->assertSame('feed host is not a valid IDN name', $reason);
		$this->assertSame('', $pinned);

		$ascii = 'unset';
		$this->assertFalse(pfb_feed_host_allowed($rawHost, $reason, $pinned, $ascii));
		$this->assertSame('', $ascii);
	}

	public function testMappedRedirectKeepsDefaultPortOfScheme(): void
	{
		$GLOBALS['pfb_test_resolve_map']['ascii.xn--bcher-kva.example.'] = [
			['type' => 'A', 'data' => '203.0.113.41'],
		];
		[$result] = $this->redirect('http://ascii.bücher.example/x', 'https://feed.example/list.txt');
		$this->assertIsArray($result);
		$this->assertSame(80, $result['port']);
	}

	/** @return array<string,array{0:string,1:string}> */
	public static function refusedHostProvider(): array
	{
		return [
			'fullwidth digit' => ["10.0.0.\u{FF11}", 'feed host is a non-canonical IP literal'],
			'CONTEXTJ failure' => ["10.0.0.1\u{200C}", 'feed host is not a valid IDN name'],
			'maps to percent' => ["10.0.0.\u{FF05}31", 'feed host is percent-encoded'],
		];
	}

	#[DataProvider('refusedHostProvider')]
	public function testRefusedHostLeavesMappedOutParamEmpty(string $host, string $expectedReason): void
	{
		$reason = '';
		$pinned = '';
		$ascii  = 'unset';
		$this->assertFalse(pfb_feed_host_allowed($host, $reason, $pinned, $ascii));
		$this->assertSame($expectedReason, $reason);
		$this->assertSame('', $ascii);
		$this->assertSame('', $pinned, 'a refused host is never pinned');
	}

	public function testAsciiHostIsReturnedUntouchedInMappedOutParam(): void
	{
		$GLOBALS['pfb_test_resolve_map']['Feeds.Example.'] = [
			['type' => 'A', 'data' => '203.0.113.42'],
		];
		$reason = '';
		$pinned = '';
		$ascii  = '';
		$this->assertTrue(pfb_feed_host_allowed('Feeds.Example', $reason, $pinned, $ascii));
		$this->assertSame('Feeds.Example', $ascii);
	}

	/** A redirect onto a host on the LAN's global IPv6 network is refused. */
	public function testRedirectToLanGlobalIpv6HostIsRefused(): void
	{
		$this->seedLan();
		$GLOBALS['pfb_test_resolve_map']['lan.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8:100:1::2'],
		];

		[$result, $reason, $pinned] = $this->redirect('https://lan.example/feed.txt', 'https://feed.example/list.txt');

		$this->assertFalse($result);
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
		$this->assertSame('', $pinned);
	}

	/** An exceptions-list address is the pin; an unlisted LAN address beside it does not refuse the hop. */
	public function testRedirectPinsTheExceptionsListAddressAheadOfAnUnlistedLanHost(): void
	{
		$this->seedLan();
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode('10.4.5.6'));
		$GLOBALS['pfb_test_resolve_map']['lan.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8:100:1::2'],
			['type' => 'A', 'data' => '10.4.5.6'],
		];

		[$result, $reason, $pinned] = $this->redirect('https://lan.example/feed.txt', 'https://feed.example/list.txt');

		$this->assertIsArray($result, "reason: {$reason}");
		$this->assertSame('', $reason);
		$this->assertSame('10.4.5.6', $pinned, 'the hop is pinned to the exceptions-list address');
	}
}
