<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Anti-drift parity between the feed-URL validator pfb_filter(..., PFB_FILTER_URL, ...)
 * in its remote-feed mode ($escape = FALSE) and the pre-fetch host guard
 * pfb_feed_host_allowed(): with the feed-host filter ENABLED (the default), for the
 * SAME resolved-host set the two MUST return the SAME accept/reject verdict, across
 * every host class they share — non-self internal (not allowlisted), internal
 * allowlisted, and public. Both read the same resolver / configured-IP / allowlist
 * doubles ($GLOBALS['pfb_test_resolve_map'] + $GLOBALS['pfb_test_configured_ips'] +
 * the base64 allowlist config), so a single seeded host drives both — any divergence
 * is a real gap between validation-time and fetch-time, not a test artefact.
 *
 * The URL the validator accepts at config time is therefore exactly the URL the fetch
 * guard would permit dialling. The toggle that gates this lives on the VALIDATOR side
 * (pfb_feed_filter_enabled); the guard has no toggle. A separate case pins that the
 * toggle — and only the toggle — is what lets the two diverge: with the filter OFF the
 * validator bypasses the guard and accepts an internal host the guard still rejects,
 * proving the parity above is the gate's doing, not an always-equal accident.
 *
 * Scenario: the URL a feed-config validation accepts is exactly the URL the fetch
 * guard will permit dialling.
 *   Background:
 *     Given the internal-address allowlist is empty (secure default)
 *     And the feed-host filter is enabled (default ON)
 *     And both decisions read the same resolver / configured-IP / allowlist doubles
 */
#[CoversFunction('pfb_filter')]
#[CoversFunction('pfb_feed_host_allowed')]
#[CoversFunction('pfb_feed_filter_enabled')]
final class FeedFilterParityTest extends TestCase
{
	protected function setUp(): void
	{
		// Secure defaults: empty config => filter ON, allowlist empty, no self IP.
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_resolve_map'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		$this->clearLocalNetworks();
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['config'], $GLOBALS['pfb_test_resolve_map'], $GLOBALS['pfb_test_configured_ips']);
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
		$this->clearLocalNetworks();
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['pfb_test_interfaces_with_gateway'] = [];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = [];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8:100:1::1'];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['lan' => '64'];
	}

	/** The host guard's boolean verdict for a host (reason/pin discarded — the gate
	 *  consumes only the verdict; the pin is a fetch-path concern). */
	private function guardVerdict(string $host): bool
	{
		$reason = '';
		$pinned = '';
		return pfb_feed_host_allowed($host, $reason, $pinned);
	}

	/** The validator's verdict for a feed URL in remote-feed mode ($escape = FALSE):
	 *  TRUE when pfb_filter accepts the URL, FALSE when it rejects it. */
	private function validatorVerdict(string $url): bool
	{
		return pfb_filter($url, PFB_FILTER_URL, 'parity', '', false) !== false;
	}

	private function setAllowlist(string $value): void
	{
		// pfBlockerNG textarea convention: stored base64-encoded.
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode($value));
	}

	/**
	 * Host classes covering every verdict branch the two decisions share, with the
	 * filter ENABLED. Each entry is [host, resolved-records, configured-self-ips,
	 * allowlist-literal, expected-shared-verdict].
	 *
	 * A self-hosted URL (every answer is the firewall, at the root) is not a shared
	 * class: the validator accepts it on its self-hosted branch and it is fetched as a
	 * local file, so the guard is never consulted for it (see the mixed-set test).
	 */
	public static function parityHostProvider(): array
	{
		return [
			// Public host: both accept (unchanged behaviour).
			'public host accepted by both' => [
				'feed.parity.public', [['type' => 'A', 'data' => '203.0.113.20']],
				[], '', '/list.txt', true,
			],
			// Non-self internal host, NOT allowlisted: both reject (the gap Phase 2 closes).
			'internal non-allowlisted host rejected by both' => [
				'feed.parity.internal', [['type' => 'A', 'data' => '10.20.30.40']],
				[], '', '/list.txt', false,
			],
			// Non-self internal host the operator allowlisted: both accept (exemption).
			'internal allowlisted host accepted by both' => [
				'feed.parity.mirror', [['type' => 'A', 'data' => '172.16.5.5']],
				[], '172.16.5.5', '/list.txt', true,
			],
			// Host resolving to BOTH the firewall itself AND a foreign internal address
			// (self listed first). Self-hosted requires EVERY address to be self, so the
			// validator must not short-circuit on the leading self address: both reject
			// on the foreign-internal address, even at the firewall root.
			'mixed self + foreign-internal host rejected by both' => [
				'feed.parity.mixed',
				[['type' => 'A', 'data' => '192.168.10.5'], ['type' => 'A', 'data' => '10.20.30.40']],
				['192.168.10.5'], '', '/', false,
			],
		];
	}

	/**
	 * With the feed-host filter ENABLED (default), the validator and the guard reach
	 * the SAME verdict for the same host — across public, internal-rejected, mixed, and
	 * internal-allowlisted. Any future divergence between the two code paths fails here.
	 */
	#[DataProvider('parityHostProvider')]
	public function testValidatorAndGuardAgreeWhenFilterEnabled(
		string $host,
		array $records,
		array $configuredIps,
		string $allowlist,
		string $path,
		bool $expected
	): void {
		// Given the host resolves to the seeded record set (same double for both), and
		// any self / allowlist context the class needs.
		$GLOBALS['pfb_test_resolve_map']["{$host}."] = $records;
		$GLOBALS['pfb_test_configured_ips'] = $configuredIps;
		if ($allowlist !== '') {
			$this->setAllowlist($allowlist);
		}

		// When each decision runs over the same host / URL (filter ON — the default).
		$guard     = $this->guardVerdict($host);
		$validator = $this->validatorVerdict("https://{$host}{$path}");

		// Then both reach the expected shared verdict, and they agree with each other.
		$this->assertSame($expected, $guard, 'fetch guard verdict');
		$this->assertSame($expected, $validator, 'feed-URL validator verdict');
		$this->assertSame($guard, $validator, 'validator and guard must return identical verdicts');
	}

	/**
	 * The toggle — and only the toggle — is what lets the two diverge. The guard has no
	 * toggle; with the filter OFF the validator stops consulting it. For a non-self
	 * internal host: filter ON => both REJECT (parity); filter OFF => the validator
	 * ACCEPTS while the guard STILL REJECTS. Asserting the ON parity first proves the
	 * OFF divergence is the gate opening, not pre-existing drift.
	 */
	public function testToggleOffDivergesValidatorFromGuard(): void
	{
		// Given a non-self internal host (foreign RFC1918, not the firewall's own).
		$GLOBALS['pfb_test_resolve_map']['internal.parity.'] = [['type' => 'A', 'data' => '192.168.50.50']];
		$url = 'https://internal.parity/list.txt';

		// When the filter is ON (default) both reject — they agree.
		$this->assertFalse($this->guardVerdict('internal.parity'), 'guard rejects a non-self internal host');
		$this->assertFalse($this->validatorVerdict($url), 'validator rejects it too while the filter is ON');

		// When the filter is toggled OFF the validator bypasses the guard and accepts,
		// while the guard's own verdict is unchanged (it has no toggle) — the documented
		// divergence, owned entirely by the gate.
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		$this->assertTrue($this->validatorVerdict($url), 'validator accepts once the filter is OFF (gate bypassed)');
		$this->assertFalse($this->guardVerdict('internal.parity'), 'the guard still rejects — only the gate moved');
	}

	/**
	 * A host is self-hosted only when EVERY resolved address is the firewall itself.
	 * The validator must not short-circuit on the FIRST self address and skip the guard:
	 * a host resolving to [self, foreign-internal] is a parity case the guard rejects
	 * (it fails closed per-candidate), so the validator must reject it too — even at the
	 * firewall root, where a PURELY self-hosted host is accepted. Asserting the pure-self
	 * accept first proves the reject is caused by the added foreign-internal address, not
	 * a blanket reject of the host.
	 *
	 * Scenario: multi-address self-hosted detection stays in parity with the guard.
	 *   Given the firewall's own address is 192.168.10.5
	 *   And the feed-host filter is enabled (default)
	 */
	public function testMixedSelfAndForeignInternalHostRejectedByBoth(): void
	{
		$GLOBALS['pfb_test_configured_ips'] = ['192.168.10.5'];
		$rootUrl = 'https://mixed.parity/';

		// Given a host that resolves ONLY to the firewall itself: the validator accepts it
		// at root on its self-hosted branch; the guard, which only remote sources reach,
		// gives the firewall's own address no exemption.
		$GLOBALS['pfb_test_resolve_map']['mixed.parity.'] = [['type' => 'A', 'data' => '192.168.10.5']];
		$this->assertTrue($this->validatorVerdict($rootUrl), 'validator accepts a purely self-hosted host at root');
		$this->assertFalse($this->guardVerdict('mixed.parity'), 'the guard grants no self exemption');

		// When the same host ALSO resolves to a foreign internal address (self listed
		// first, so the old first-match short-circuit would have wrongly accepted it).
		$GLOBALS['pfb_test_resolve_map']['mixed.parity.'] = [
			['type' => 'A', 'data' => '192.168.10.5'],   // the firewall itself
			['type' => 'A', 'data' => '10.20.30.40'],    // a foreign internal address
		];

		// Then both REJECT — the validator falls through to the guard instead of
		// short-circuiting on the leading self address, keeping the verdicts in parity.
		$this->assertFalse($this->guardVerdict('mixed.parity'), 'guard rejects on the foreign-internal address');
		$this->assertFalse($this->validatorVerdict($rootUrl), 'validator must also reject — no self short-circuit');
	}

	/** A host on the LAN's global IPv6 network is refused by the URL gate and by the guard. */
	public function testLanGlobalIpv6HostIsRejectedByValidatorAndGuard(): void
	{
		$this->seedLan();
		$GLOBALS['pfb_test_resolve_map']['lan.feed.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8:100:1::2'],
		];

		$this->assertFalse($this->guardVerdict('lan.feed.example'), 'a host on a network behind the firewall is not permitted');
		$this->assertFalse(
			$this->validatorVerdict('https://lan.feed.example/list.txt'),
			'PFB_FILTER_URL must refuse that host too'
		);
	}
}
