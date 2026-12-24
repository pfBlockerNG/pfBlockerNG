<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_collect_localip() — local-IPv6 recognition for Reports/Alerts external-host detection.
 *
 * pfb_daemon_filterlog() uses pfb_collect_localip() to tell apart local and remote
 * hosts: if the destination IP is in the local set, the *source* is the external host
 * (inbound); otherwise the *destination* is external (outbound). When a local IPv6
 * address from a dynamic prefix (track6/dhcp6/SLAAC — where interfaces[x][ipaddr] is
 * a keyword like 'track6', not a literal IP) is not recognised as local, the local host
 * ends up being treated as the external host and GeoIP/ASN run against the user's own
 * ISP instead of the foreign source.
 *
 * Scenario: Local-IPv6 recognition in pfb_collect_localip()
 *   Background:
 *     Given a LAN interface using dynamic IPv6 (ipaddr='track6'), so the stored config
 *           entry carries no literal IPv6 address
 *     And   the interface's runtime IPv6 address is 2001:db8:1:2::1 /64 (fetched via
 *           get_configured_ipv6_addresses / get_interface_subnetv6 at runtime)
 *     And   a WAN interface with a static IPv4 192.168.1.1/24
 *
 *   Case A (local IPv6 — the bug):
 *     When pfb_collect_localip() is called
 *     Then an address inside the local /64 (e.g. 2001:db8:1:2::1234) MUST be
 *          recognised as local (isset in $pfb_local OR pfb_local_ip returns TRUE)
 *     [This assertion FAILS before the fix and PASSES after it]
 *
 *   Case B (external IPv6):
 *     When pfb_collect_localip() is called
 *     Then an address outside the local prefix (e.g. 2400:cb00::1, a well-known
 *          Cloudflare GUA outside the /64) must NOT be recognised as local
 *
 *   Case C (IPv4 unchanged):
 *     When pfb_collect_localip() is called
 *     Then a host inside the static IPv4 /24 (e.g. 192.168.1.42) is still recognised
 *          as local, proving the IPv4 path is byte-identical after the fix
 */
#[CoversFunction('pfb_collect_localip')]
#[CoversFunction('pfb_local_ip')]
final class CollectLocalIpV6Test extends TestCase
{
	/** Saved $GLOBALS state to restore after each test. */
	private bool $hadConfig = false;
	private array $savedConfig = [];

	/** The runtime IPv6 address the "track6" LAN interface resolves to. */
	private const LAN_IPV6_ADDR   = '2001:db8:1:2::1';
	private const LAN_IPV6_BITS   = 64;
	private const LAN_IPV6_SUBNET = '2001:db8:1:2::/64';

	/** An IPv6 inside the local /64. */
	private const LOCAL_IPV6_HOST = '2001:db8:1:2::1234';

	/** An IPv6 outside the local prefix — Cloudflare GUA, clearly not on our /64. */
	private const EXTERNAL_IPV6 = '2400:cb00::1';

	/** The static IPv4 WAN interface address and subnet. */
	private const WAN_IPV4_ADDR = '192.168.1.1';
	private const WAN_IPV4_BITS = 24;

	/** A host inside the IPv4 /24. */
	private const LOCAL_IPV4_HOST = '192.168.1.42';

	protected function setUp(): void
	{
		$this->hadConfig   = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? [];

		// Minimal config: one dynamic-IPv6 LAN (track6), one static-IPv4 WAN, no VIPs/NAT.
		$GLOBALS['config'] = [
			'interfaces' => [
				'lan' => [
					'enable' => '',
					'ipaddr' => 'track6',    // dynamic — NOT a literal IPv6 addr
					'ipaddrv6' => 'track6',
					// No 'subnet' / 'subnetv6' here: the stored value is the keyword.
				],
				'wan' => [
					'enable' => '',
					'ipaddr' => self::WAN_IPV4_ADDR,
					'subnet' => (string) self::WAN_IPV4_BITS,
				],
			],
			'virtualip'  => ['vip' => []],
			'nat'        => ['rule' => [], 'onetoone' => []],
			'aliases'    => ['alias' => []],
		];

		// Seed the test-visible globals the doubles key on.
		$GLOBALS['pfb_test_interface_ip']            = [];
		$GLOBALS['pfb_test_configured_ipv6']         = ['lan' => self::LAN_IPV6_ADDR];
		$GLOBALS['pfb_test_interface_subnetv6']      = ['lan' => (string) self::LAN_IPV6_BITS];
	}

	protected function tearDown(): void
	{
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		unset(
			$GLOBALS['pfb_test_interface_ip'],
			$GLOBALS['pfb_test_configured_ipv6'],
			$GLOBALS['pfb_test_interface_subnetv6'],
			$GLOBALS['pfb_test_interfaces_with_gatewayv6'],
			$GLOBALS['pfb_test_real_interface'],
			$GLOBALS['pfb_test_ifaddrs'],
		);
	}

	// -------------------------------------------------------------------------
	// Case A — local IPv6 (the bug: fails before fix, passes after)
	// -------------------------------------------------------------------------

	public function testLocalIpv6FromDynamicPrefixIsRecognisedAsLocal(): void
	{
		// Scenario: Local IPv6 address from a track6 interface must be in the local set.
		//
		// Given  pfb_collect_localip() pulls runtime IPv6 from get_configured_ipv6_addresses()
		// When   we ask whether 2001:db8:1:2::1234 is local
		// Then   it must be recognised — either as an exact key in $pfb_local OR via
		//        pfb_local_ip() matching the /64 in $pfb_localsub.
		//
		// Before the fix: dynamic IPv6 is invisible → this assertion FAILS (RED).
		// After  the fix: runtime IPv6 is collected  → this assertion PASSES (GREEN).

		[$pfb_local, $pfb_localsub] = pfb_collect_localip();

		$isLocal = isset($pfb_local[self::LOCAL_IPV6_HOST])
			|| pfb_local_ip(self::LOCAL_IPV6_HOST, $pfb_localsub);

		$this->assertTrue(
			$isLocal,
			sprintf(
				"Local IPv6 %s (inside %s from a track6 interface) must be recognised as local.\n"
				. "pfb_local keys: %s\npfb_localsub: %s",
				self::LOCAL_IPV6_HOST,
				self::LAN_IPV6_SUBNET,
				implode(', ', array_keys($pfb_local)),
				implode(', ', $pfb_localsub),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Case B — external IPv6
	// -------------------------------------------------------------------------

	public function testExternalIpv6IsNotRecognisedAsLocal(): void
	{
		// Scenario: An IPv6 address outside the local prefix must NOT be in the local set.
		//
		// Given  the LAN /64 is 2001:db8:1:2::/64
		// When   we ask whether 2400:cb00::1 is local
		// Then   it must NOT be recognised.

		[$pfb_local, $pfb_localsub] = pfb_collect_localip();

		$isLocal = isset($pfb_local[self::EXTERNAL_IPV6])
			|| pfb_local_ip(self::EXTERNAL_IPV6, $pfb_localsub);

		$this->assertFalse(
			$isLocal,
			sprintf(
				"External IPv6 %s must NOT be recognised as local (local prefix is %s).\n"
				. "pfb_localsub: %s",
				self::EXTERNAL_IPV6,
				self::LAN_IPV6_SUBNET,
				implode(', ', $pfb_localsub),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Case C — IPv4 path unchanged (regression guard)
	// -------------------------------------------------------------------------

	public function testIpv4LocalHostIsStillRecognisedAfterFix(): void
	{
		// Scenario: The IPv4 code path must be byte-identical after the fix.
		//
		// Given  the WAN interface has a static IPv4 192.168.1.1/24
		// When   we ask whether 192.168.1.42 is local
		// Then   it must be recognised (the /24 is expanded to exact hosts OR put in $pfb_localsub).

		[$pfb_local, $pfb_localsub] = pfb_collect_localip();

		$isLocal = isset($pfb_local[self::LOCAL_IPV4_HOST])
			|| pfb_local_ip(self::LOCAL_IPV4_HOST, $pfb_localsub);

		$this->assertTrue(
			$isLocal,
			sprintf(
				"Local IPv4 %s (inside %s/24) must still be recognised as local after the fix.\n"
				. "pfb_local keys: %s\npfb_localsub: %s",
				self::LOCAL_IPV4_HOST,
				self::WAN_IPV4_ADDR,
				implode(', ', array_keys($pfb_local)),
				implode(', ', $pfb_localsub),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Case E — static IPv6 on an interface, via the runtime address path
	// -------------------------------------------------------------------------

	public function testStaticIpv6IsLocalViaRuntimeAddressesRegardlessOfAssignmentMode(): void
	{
		// Scenario: A STATIC IPv6 interface must be recognised as local via $pfb_localsub
		//           in CIDR notation, exactly like the dynamic (track6/dhcp6/SLAAC) case.
		//
		// Background:
		//   pfSense stores a static IPv6 assignment with the literal address directly in
		//   interfaces[x]['ipaddrv6'] and the prefix bits in ['subnetv6'] (dynamic modes
		//   store a keyword — 'slaac'/'dhcp6'/'track6' — in ['ipaddrv6'] instead);
		//   interfaces[x]['ipaddr'] holds the IPv4 value or a mode keyword (dhcp/pppoe/…)
		//   and NEVER an IPv6 literal. So the config-interface loop in
		//   pfb_collect_localip() (which only reads ['ipaddr']/['subnet']) cannot see a
		//   static IPv6 either — static and dynamic v6 both rely on the single runtime
		//   block that calls get_configured_ipv6_addresses() + get_interface_subnetv6(),
		//   which reports the live address for EVERY v6 mode alike. That runtime block
		//   calls gen_subnetv6(addr, bits) and MUST append "/{bits}" to form CIDR
		//   notation before storing in $pfb_localsub, or ip_in_subnet() fails to match
		//   hosts inside the prefix.
		//
		// Given  a LAN interface whose static IPv6 resolves at runtime to 2001:db8:99:1::1/64
		// When   pfb_collect_localip() is called
		// Then   a host inside the /64 (e.g. 2001:db8:99:1::abcd) is recognised as local

		$GLOBALS['config']['interfaces']['lan'] = [
			'enable'   => '',
			// Real pfSense schema: a static assignment puts the v6 literal itself here.
			'ipaddrv6' => '2001:db8:99:1::1',
			'subnetv6' => '64',
			// 'ipaddr' never carries a v6 literal for a static assignment — leave it at
			// the IPv4 default so the config-interface loop contributes nothing for v6.
			'ipaddr'   => '',
			'subnet'   => '',
		];
		// The static address surfaces through the same runtime lookup as track6/dhcp6/SLAAC.
		$GLOBALS['pfb_test_configured_ipv6']    = ['lan' => '2001:db8:99:1::1'];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['lan' => '64'];

		[$pfb_local, $pfb_localsub] = pfb_collect_localip();

		$host = '2001:db8:99:1::abcd';
		$isLocal = isset($pfb_local[$host]) || pfb_local_ip($host, $pfb_localsub);

		$this->assertTrue(
			$isLocal,
			sprintf(
				"Host %s inside static IPv6 /64 must be recognised as local.\n"
				. "pfb_local keys: %s\npfb_localsub: %s",
				$host,
				implode(', ', array_keys($pfb_local)),
				implode(', ', $pfb_localsub),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Case F — IPv6 VIP subnet recognised as local
	// -------------------------------------------------------------------------

	public function testIpv6VipSubnetIsRecognisedAsLocal(): void
	{
		// Scenario: A virtual-IP entry carrying an IPv6 subnet must contribute a valid
		//           CIDR entry to $pfb_localsub so hosts inside it are recognised local.
		//
		// Background:
		//   pfb_collect_localip() also processes config virtualip/vip[].  For an IPv6
		//   subnet entry it calls gen_subnetv6(subnet, bits) and MUST append "/{bits}".
		//   Before the fix the bare network address was stored, breaking ip_in_subnet().
		//
		// Given  a VIP entry with subnet 2001:db8:cafe:: / bits 48
		// When   pfb_collect_localip() is called
		// Then   a host inside the /48 (e.g. 2001:db8:cafe:1::1) is recognised as local

		$GLOBALS['config']['virtualip']['vip'] = [
			[
				'mode'        => 'ipalias',
				'subnet'      => '2001:db8:cafe::',
				'subnet_bits' => '48',
			],
		];
		// Clear interfaces so no IPv4 paths contaminate the check.
		$GLOBALS['config']['interfaces']     = [];
		$GLOBALS['pfb_test_configured_ipv6'] = [];

		[$pfb_local, $pfb_localsub] = pfb_collect_localip();

		$host = '2001:db8:cafe:1::1';
		$isLocal = isset($pfb_local[$host]) || pfb_local_ip($host, $pfb_localsub);

		$this->assertTrue(
			$isLocal,
			sprintf(
				"Host %s inside IPv6 VIP /48 must be recognised as local.\n"
				. "pfb_localsub: %s",
				$host,
				implode(', ', $pfb_localsub),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Case D — #461 regression guard: empty-string interface node is skipped
	// -------------------------------------------------------------------------

	public function testEmptyStringInterfaceNodeIsSkippedWithoutFatal(): void
	{
		// Scenario: pfb_collect_localip() must not fatal when an interfaces config
		//           entry is an empty string (pfSense parses <lan></lan> as "").
		//
		// Background:
		//   pfSense's XML parser stores an EMPTY element (e.g. <opt1></opt1>) as the
		//   empty string "" rather than an array. Core get_interfaces_with_gateway()
		//   dereferences $ifcfg['ipaddr'] on every node without an array guard, which
		//   throws "Cannot access offset of type string on string" under PHP 8 (#461).
		//   The fix enumerates interfaces directly and skips any non-array node.
		//
		// Given  a config with a well-formed dynamic-WAN interface ('wan' => dhcp)
		//        and a malformed empty-string node ('opt1' => '')
		// When   pfb_collect_localip() runs
		// Then   it does NOT fatal (reaching the asserts proves no exception)
		//        AND the gateway interface's IP is collected into $pfb_local
		//        AND the empty-string node is silently skipped (no error)

		// Override the config for this specific test case.
		$GLOBALS['config']['interfaces'] = [
			'wan'  => ['if' => 'vtnet0', 'ipaddr' => 'dhcp'],
			'lan'  => ['if' => 'vtnet1', 'ipaddr' => '192.168.1.1', 'subnet' => '24'],
			'opt1' => '',
		];
		$GLOBALS['pfb_test_interface_ip'] = ['wan' => '203.0.113.5'];

		// When: call the function under test (a fatal/TypeError would abort here)
		[$pfb_local, ] = pfb_collect_localip();

		// Then: the gateway WAN IP must appear in $pfb_local (keyed by IP value)
		$this->assertArrayHasKey(
			'203.0.113.5',
			$pfb_local,
			"The dynamic-WAN IP 203.0.113.5 must be collected into \$pfb_local "
			. "even when an empty-string interface node ('opt1' => '') is present. "
			. "pfb_local keys: " . implode(', ', array_keys($pfb_local))
		);

		// The empty-string 'opt1' node must not surface as an IP or cause a crash —
		// reaching this line without a TypeError is the primary regression guard.
		// (No explicit assertNotContains needed: the key '' cannot be a valid IP address,
		// and reaching this assertion with $pfb_local populated proves the walk completed.)
		$this->assertNotContains(
			'',
			array_keys($pfb_local),
			"The empty-string 'opt1' node must not produce a '' key in \$pfb_local"
		);
	}

	/** The firewall log's daemon calls without an argument: a WAN's network stays local, and nothing is asked of the interfaces. */
	public function testDefaultCallKeepsTheWanNetworkAndAddsNoOtherAddress(): void
	{
		$GLOBALS['config']['interfaces'] = ['wan' => ['if' => 'em0', 'ipaddr' => 'dhcp', 'ipaddrv6' => 'dhcp6'], 'opt1' => ['if' => 'ovpns1']];
		$GLOBALS['pfb_test_interface_ip'] = ['opt1' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_subnet'] = ['opt1' => '24'];
		$GLOBALS['config']['virtualip']['vip'] = [
			['mode' => 'ipalias', 'interface' => 'wan', 'uniqid' => 'a1', 'subnet' => '3fff:3::1', 'subnet_bits' => '64']];
		$GLOBALS['pfb_test_configured_ipv6'] = ['wan' => '3fff:1::1'];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['wan' => '64'];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = ['wan'];
		$GLOBALS['pfb_test_real_interface'] = ['wan' => 'em0'];
		$GLOBALS['pfb_test_ifaddrs'] = ['em0' => ['198.51.100.1', '203.0.113.1', '3fff:1::1', '3fff:4::1']];

		[$local, $localsub] = pfb_collect_localip();
		[$kill_local, $kill_localsub] = pfb_collect_localip(FALSE);
		unset($GLOBALS['pfb_test_interface_subnet']);

		$this->assertEqualsCanonicalizing(['Disabled', '192.0.2.1', '3fff:1::1', '3fff:3::1'], array_keys($local));
		$this->assertEqualsCanonicalizing(['3fff:1::/64', '3fff:3::/64'], array_values($localsub));
		$this->assertArrayHasKey('3fff:4::1', $kill_local, 'the seed has an address that only Kill States asks for');
		$this->assertContains('192.0.2.1/24', $kill_localsub, 'the seed has a network that only Kill States asks for');
	}
}
