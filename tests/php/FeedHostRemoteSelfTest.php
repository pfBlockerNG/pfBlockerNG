<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Block Private-Address: the firewall's own address is exempt only for a feed URL
 * the operator wrote as self-hosted (every answer is the box itself, served from
 * the web root). An address from DNS or a redirect -- a DNS answer for a remote
 * feed host, or a redirect hop's target -- gets no self exemption; it passes only
 * when it is public or on the operator's allowlist. The allowlist is parsed per
 * line, and '#' starts a comment.
 *
 * Scenario: a remote feed cannot steer the download onto the firewall itself.
 *   Background:
 *     Given the feed-host filter is on and the allowlist is empty
 *     And the resolver is driven by $GLOBALS['pfb_test_resolve_map']
 */
#[CoversFunction('pfb_feed_host_allowed')]
#[CoversFunction('pfb_feed_redirect_target')]
#[CoversFunction('pfb_feed_internal_allowlist')]
#[CoversFunction('pfb_filter')]
#[CoversFunction('pfb_ip_is_self')]
final class FeedHostRemoteSelfTest extends TestCase
{
	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_resolve_map'] = [];
		$GLOBALS['pfb_test_configured_ips'] = ['192.168.1.1'];
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['config'], $GLOBALS['pfb_test_resolve_map'], $GLOBALS['pfb_test_configured_ips']);
	}

	private function setAllowlist(string $value): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode($value));
	}

	/** @return array{0: bool, 1: string, 2: string} allowed, reason, pinned */
	private function guard(string $host): array
	{
		$reason = '';
		$pinned = '';
		$allowed = pfb_feed_host_allowed($host, $reason, $pinned);
		return [$allowed, $reason, $pinned];
	}

	// --- A DNS answer for a remote feed host ------------------------------------

	/** R1. A remote feed host whose answer set includes loopback is refused. */
	public function test_R1_remote_host_answering_loopback_is_refused(): void
	{
		$GLOBALS['pfb_test_resolve_map']['internal-answer.example.'] = [
			['type' => 'A', 'data' => '127.0.0.1'],
			['type' => 'A', 'data' => '203.0.113.40'],
		];

		[$allowed, $reason, $pinned] = $this->guard('internal-answer.example');

		$this->assertFalse($allowed, 'loopback in a remote answer set must not be dialled');
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
		$this->assertSame('', $pinned);
	}

	/** R2. A remote feed host answering the box's own LAN address is refused. */
	public function test_R2_remote_host_answering_the_box_address_is_refused(): void
	{
		$GLOBALS['pfb_test_resolve_map']['internal-answer-lan.example.'] = [
			['type' => 'A', 'data' => '192.168.1.1'],
		];

		[$allowed, $reason] = $this->guard('internal-answer-lan.example');

		$this->assertFalse($allowed, "the box's own internal address must not be dialled for a remote host");
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
	}

	/** R8. IPv6: a remote host answering the IPv6 loopback, or the box's own IPv6 address, is refused. */
	public function test_R8_remote_host_answering_an_ipv6_self_address_is_refused(): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = 'fd00:1::1';
		$GLOBALS['pfb_test_resolve_map']['internal-answer6.example.'] = [
			['type' => 'AAAA', 'data' => '::1'],
			['type' => 'AAAA', 'data' => '2001:db8::40'],
		];
		$GLOBALS['pfb_test_resolve_map']['internal-answer6-lan.example.'] = [
			['type' => 'AAAA', 'data' => 'fd00:1::1'],
			['type' => 'AAAA', 'data' => '2001:db8::41'],
		];

		[$loopback] = $this->guard('internal-answer6.example');
		[$lan] = $this->guard('internal-answer6-lan.example');

		$this->assertFalse($loopback, 'the IPv6 loopback in a remote answer set must not be dialled');
		$this->assertFalse($lan, "the box's own IPv6 address in a remote answer set must not be dialled");
	}

	/** C1. Control: the operator's allowlist still admits that address. */
	public function test_C1_allowlisted_box_address_is_admitted(): void
	{
		$GLOBALS['pfb_test_resolve_map']['mirror.example.'] = [
			['type' => 'A', 'data' => '192.168.1.1'],
		];
		$this->setAllowlist('192.168.1.1');

		[$allowed, $reason, $pinned] = $this->guard('mirror.example');

		$this->assertTrue($allowed, $reason);
		$this->assertSame('192.168.1.1', $pinned);
	}

	// --- A redirect hop ---------------------------------------------------------

	/** R3. A redirect to a host that resolves to the box itself is not followed. */
	public function test_R3_redirect_hop_onto_the_box_is_refused(): void
	{
		$GLOBALS['pfb_test_resolve_map']['box-hop.example.'] = [
			['type' => 'A', 'data' => '192.168.1.1'],
		];
		$reason = '';
		$pinned = '';

		$next = pfb_feed_redirect_target('http://box-hop.example/pfblockerng/x.txt', 'https://feed.example/list.txt', $reason, $pinned);

		$this->assertFalse($next, 'a hop onto the firewall must not be followed');
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
	}

	/** R4. A redirect to the loopback literal is not followed either. */
	public function test_R4_redirect_hop_to_loopback_literal_is_refused(): void
	{
		$reason = '';
		$pinned = '';

		$next = pfb_feed_redirect_target('http://127.0.0.1:8080/x.txt', 'https://feed.example/list.txt', $reason, $pinned);

		$this->assertFalse($next, 'a hop onto loopback must not be followed');
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
	}

	/** C2. Control: a self-hosted feed URL the operator wrote (web root) is still accepted. */
	public function test_C2_operator_self_hosted_url_is_still_accepted(): void
	{
		$GLOBALS['pfb_test_resolve_map']['pfsense.home.arpa.'] = [
			['type' => 'A', 'data' => '192.168.1.1'],
		];

		$this->assertTrue(pfb_filter('http://pfsense.home.arpa/feed.txt', PFB_FILTER_URL, 'test', '', TRUE),
			'a URL whose every answer is the firewall, at the web root, stays a self-hosted feed');
		$this->assertTrue(pfb_filter('http://127.0.0.1/feed.txt', PFB_FILTER_URL, 'test', '', TRUE));
	}

	// --- The firewall's own public (WAN) address ---------------------------------

	/**
	 * R9. A remote feed host answering the box's own public interface address is refused: the
	 * address is not internal, but it is the firewall itself, and it comes from DNS.
	 */
	public function test_R9_remote_host_answering_the_box_public_address_is_refused(): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = '198.51.100.7';
		$GLOBALS['pfb_test_resolve_map']['self-answer-wan.example.'] = [
			['type' => 'A', 'data' => '198.51.100.7'],
		];
		$this->assertFalse(pfb_ip_is_internal('198.51.100.7'), 'before-state: the WAN address is public');

		[$allowed, $reason, $pinned] = $this->guard('self-answer-wan.example');

		$this->assertFalse($allowed, "the box's own public address must not be dialled for a remote host");
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
		$this->assertSame('', $pinned);
	}

	/** R10. A redirect hop onto a host that resolves to the box's public address is not followed. */
	public function test_R10_redirect_hop_onto_the_box_public_address_is_refused(): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = '198.51.100.7';
		$GLOBALS['pfb_test_resolve_map']['wan-hop.example.'] = [
			['type' => 'A', 'data' => '198.51.100.7'],
		];
		$reason = '';
		$pinned = '';

		$next = pfb_feed_redirect_target('http://wan-hop.example/x.txt', 'https://feed.example/list.txt', $reason, $pinned);

		$this->assertFalse($next, "a hop onto the firewall's public address must not be followed");
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
	}

	/** C4. Control: the operator's allowlist admits the box's public address, and a public host stays allowed. */
	public function test_C4_allowlisted_box_public_address_is_admitted(): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = '198.51.100.7';
		$GLOBALS['pfb_test_resolve_map']['wan-mirror.example.'] = [
			['type' => 'A', 'data' => '198.51.100.7'],
		];
		$GLOBALS['pfb_test_resolve_map']['public.example.'] = [
			['type' => 'A', 'data' => '203.0.113.50'],
		];
		$this->setAllowlist('198.51.100.7');

		[$allowed, $reason, $pinned] = $this->guard('wan-mirror.example');
		[$public] = $this->guard('public.example');

		$this->assertTrue($allowed, $reason);
		$this->assertSame('198.51.100.7', $pinned);
		$this->assertTrue($public, 'a public address that is not the firewall stays allowed');
	}

	// --- Other spellings of the firewall's own address ---------------------------

	/**
	 * @return iterable<string, array{0: string}> the box's public 198.51.100.7, spelled as
	 * IPv6: mapped (dotted, hex, upper case), IPv4-compatible, and IPv4-translated
	 */
	public static function boxAddressAsIpv6Provider(): iterable
	{
		yield 'mapped, dotted'     => ['::ffff:198.51.100.7'];
		yield 'mapped, hex'        => ['::ffff:c633:6407'];
		yield 'mapped, upper case' => ['::FFFF:C633:6407'];
		yield 'mapped, zero-padded' => ['0:0:0:0:0:ffff:c633:6407'];
		yield 'IPv4-compatible'    => ['::198.51.100.7'];
		yield 'IPv4-translated'    => ['::ffff:0:198.51.100.7'];
	}

	/**
	 * R11. A remote feed host answering the box's public IPv4 address written as IPv6 is
	 * refused like the plain address, also when a public address is in the same answer set.
	 */
	#[DataProvider('boxAddressAsIpv6Provider')]
	public function test_R11_remote_host_answering_the_box_address_as_ipv6_is_refused(string $spelling): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = '198.51.100.7';
		$GLOBALS['pfb_test_resolve_map']['self-answer-map.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8::50'],
			['type' => 'AAAA', 'data' => $spelling],
		];

		[$allowed, $reason] = $this->guard('self-answer-map.example');

		$this->assertFalse($allowed, "{$spelling} is the firewall itself and must not be dialled for a remote host");
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
	}

	/** R12. A redirect hop onto a host answering the box's address as mapped IPv6 is not followed. */
	public function test_R12_redirect_hop_onto_the_box_address_as_mapped_ipv6_is_refused(): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = '198.51.100.7';
		$GLOBALS['pfb_test_resolve_map']['map-hop.example.'] = [
			['type' => 'AAAA', 'data' => '::ffff:198.51.100.7'],
		];
		$reason = '';
		$pinned = '';

		$next = pfb_feed_redirect_target('http://map-hop.example/pfblockerng/nested/x.txt', 'https://feed.example/list.txt', $reason, $pinned);

		$this->assertFalse($next, 'a hop onto the firewall must not be followed');
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
	}

	/** R13. The box's own public IPv6 address in another spelling (upper case, zero-padded) is refused. */
	public function test_R13_remote_host_answering_the_box_ipv6_address_in_another_spelling_is_refused(): void
	{
		$GLOBALS['pfb_test_configured_ips'][] = '2001:db8::1';
		$GLOBALS['pfb_test_resolve_map']['upper6.example.'] = [
			['type' => 'AAAA', 'data' => '2001:DB8::1'],
		];
		$GLOBALS['pfb_test_resolve_map']['padded6.example.'] = [
			['type' => 'AAAA', 'data' => '2001:0db8:0:0:0:0:0:1'],
		];

		[$upper] = $this->guard('upper6.example');
		[$padded] = $this->guard('padded6.example');

		$this->assertFalse($upper, '2001:DB8::1 is the firewall itself');
		$this->assertFalse($padded, '2001:0db8:0:0:0:0:0:1 is the firewall itself');
	}

	/** C5. Control: another host's public address, mapped or in any IPv6 spelling, stays allowed. */
	public function test_C5_another_host_public_address_in_any_spelling_stays_allowed(): void
	{
		$GLOBALS['pfb_test_configured_ips'] = ['192.168.1.1', '198.51.100.7', '2001:db8::1'];
		$GLOBALS['pfb_test_resolve_map']['public-map.example.'] = [
			['type' => 'AAAA', 'data' => '::ffff:203.0.113.50'],
		];
		$GLOBALS['pfb_test_resolve_map']['public6.example.'] = [
			['type' => 'AAAA', 'data' => '2001:0DB8:0:0:0:0:0:40'],
		];

		[$mapped, $mappedReason, $mappedPin] = $this->guard('public-map.example');
		[$six, $sixReason] = $this->guard('public6.example');

		$this->assertTrue($mapped, $mappedReason);
		$this->assertSame('::ffff:203.0.113.50', $mappedPin, 'the answer is pinned as the resolver gave it');
		$this->assertTrue($six, $sixReason);
	}

	/** R15. An answer whose data is not an address is no candidate: a host with no other answer is refused. */
	public function test_R15_an_answer_that_is_not_an_address_is_no_candidate(): void
	{
		$GLOBALS['pfb_test_resolve_map']['odd.example.'] = [
			['type' => 'A', 'data' => 'not-an-address'],
		];

		[$allowed, $reason, $pinned] = $this->guard('odd.example');

		$this->assertFalse($allowed);
		$this->assertSame('feed host did not resolve to a valid address', $reason);
		$this->assertSame('', $pinned);
	}

	/** R14. A candidate holding a NUL byte is not the firewall, and is rejected without an error. */
	public function test_R14_a_candidate_with_a_nul_byte_is_not_self(): void
	{
		$this->assertFalse(pfb_ip_is_self("127.0.0.1\0"));
		$this->assertFalse(pfb_ip_is_self("::1\0x"));
	}

	// --- The IPv6 unspecified address -------------------------------------------

	/**
	 * R16. A remote feed host answering the IPv6 unspecified address '::' is refused: a
	 * connection to '::' reaches the firewall itself, as one to 0.0.0.0 does.
	 */
	public function test_R16_remote_host_answering_the_ipv6_unspecified_address_is_refused(): void
	{
		$GLOBALS['pfb_test_resolve_map']['unspec6.example.'] = [
			['type' => 'AAAA', 'data' => '::'],
		];
		$GLOBALS['pfb_test_resolve_map']['unspec6-mixed.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8::60'],
			['type' => 'AAAA', 'data' => '0:0:0:0:0:0:0:0'],
		];

		[$allowed, $reason, $pinned] = $this->guard('unspec6.example');
		[$mixed, $mixedReason] = $this->guard('unspec6-mixed.example');

		$this->assertFalse($allowed, "'::' must not be dialled for a remote host");
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
		$this->assertSame('', $pinned);
		$this->assertFalse($mixed, "'::' in a remote answer set must not be dialled");
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $mixedReason);
	}

	/**
	 * R17. A redirect hop onto a host answering '::' is not followed. (A bracketed '[::]'
	 * literal hop is refused before any address check, as every bracketed literal is.)
	 */
	public function test_R17_redirect_hop_onto_the_ipv6_unspecified_address_is_refused(): void
	{
		$GLOBALS['pfb_test_resolve_map']['unspec6-hop.example.'] = [
			['type' => 'AAAA', 'data' => '::'],
		];
		$reason = '';
		$pinned = '';

		$next = pfb_feed_redirect_target('http://unspec6-hop.example/pfblockerng/nested/x.txt', 'https://feed.example/list.txt', $reason, $pinned);

		$this->assertFalse($next, "a hop onto a host answering '::' must not be followed");
		$this->assertStringStartsWith('feed host resolves to a non-permitted address (', $reason);
		$this->assertSame('', $pinned);
	}

	/** C7. Control: the operator's allowlist still admits '::'. */
	public function test_C7_allowlisted_ipv6_unspecified_address_is_admitted(): void
	{
		$GLOBALS['pfb_test_resolve_map']['unspec6.example.'] = [
			['type' => 'AAAA', 'data' => '::'],
		];
		$this->setAllowlist('::');

		[$allowed, $reason, $pinned] = $this->guard('unspec6.example');

		$this->assertTrue($allowed, $reason);
		$this->assertSame('::', $pinned);
	}

	/** C6. Control: a name answering only the IPv6 loopback, at the web root, is a self-hosted feed. */
	public function test_C6_a_name_answering_the_ipv6_loopback_is_self_hosted(): void
	{
		$GLOBALS['pfb_test_resolve_map']['lo6.example.'] = [
			['type' => 'AAAA', 'data' => '::1'],
		];

		$this->assertTrue(pfb_ip_is_self('::1'));
		$this->assertTrue(pfb_filter('http://lo6.example/feed.txt', PFB_FILTER_URL, 'test', '', TRUE));
	}

	// --- Allowlist parsing --------------------------------------------------------

	/** R5. A commented-out line exempts nothing, with or without a space after '#'. */
	public function test_R5_commented_out_allowlist_lines_are_not_entries(): void
	{
		$this->setAllowlist("# 10.0.0.0/8\n#172.16.0.0/12\n  # 192.168.0.0/16, 100.64.0.0/10");

		$this->assertSame([], pfb_feed_internal_allowlist());
	}

	/** R6. A trailing comment is dropped and the entry before it kept. */
	public function test_R6_trailing_comment_keeps_the_entry_before_it(): void
	{
		$this->setAllowlist("10.1.0.0/16 # lab mirror 10.2.0.0/16");

		$this->assertSame(['10.1.0.0/16'], pfb_feed_internal_allowlist());
	}

	/** C3. Control: several entries on one line, comma or space separated, still parse. */
	public function test_C3_several_entries_on_one_line_still_parse(): void
	{
		$this->setAllowlist("10.0.0.0/8, 192.168.1.10 fd00::/8\n172.16.0.1");

		$this->assertSame(['10.0.0.0/8', '192.168.1.10', 'fd00::/8', '172.16.0.1'], pfb_feed_internal_allowlist());
	}

	/** R7. The caller receives the count of invalid entries; comments are not counted. */
	public function test_R7_ignored_count_reaches_the_caller(): void
	{
		$this->setAllowlist("not-an-ip\n10.0.0.0/8 # ok\n999.0.0.0/8\n# a comment");
		$ignored = -1;

		$entries = pfb_feed_internal_allowlist($ignored);

		$this->assertSame(['10.0.0.0/8'], $entries);
		$this->assertSame(2, $ignored, 'the two invalid entries, and not the comment, are counted for the caller');
	}
}
