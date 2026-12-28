<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4276 — 'none' is the DNSBL VIP selectors' "no VIP" option. The DNSBL page and the wizard's step 3 map it to
 * '' before they validate, but pfSense's wizard.php saves a step's bound fields before it runs that step's action, so
 * the wizard stores the literal 'none' in pfblockerng_wizard/step3 and step 4 copies it into the DNSBL settings.
 * pfSense knows no VIP 'none' (get_configured_vip_interface() returns NULL), so a stored 'none' read as a deleted VIP:
 * "DNSBL disabled: IPv6 VIP none no longer exists in Firewall > Virtual IPs" once a block answers with the VIP.
 *
 * Given a valid IPv4 VIP and the stored IPv6 'none', the readers treat 'none' as "no VIP", and the wizard no longer
 * writes it. Real '_vip…' ids, deleted ids and wrong-interface ids behave as before.
 *
 * Doubles (pfsense_doubles.php): get_configured_vip_interface() gives 'opt-double' for '_vip_test_*', NULL for
 * '_vip_gone_*' and for 'none'; pfb_get_vips() resolves the ids seeded in $GLOBALS['pfb_test_vip_list'].
 */
#[CoversFunction('pfb_validate_vips')]
#[CoversFunction('pfb_dnsbl_vip_missing')]
#[CoversFunction('pfb_dnsbl_stale_vip_warning')]
#[CoversFunction('pfb_wizard_dnsvip_settings')]
final class DnsblVipNoneSentinelTest extends TestCase
{
	protected function setUp(): void
	{
		$GLOBALS['pfb_test_vip_list'] = ['_vip_test_4' => '203.0.113.10', '_vip_test_6' => '2001:db8::10'];
		unset($GLOBALS['pfb_test_specialnet'], $GLOBALS['pfb_test_configured_subnets']);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb_test_vip_list'] = [];
	}

	// --- pfb_validate_vips ---

	public function testAValidIpv4VipWithIpv6NoneValidates(): void
	{
		// The reporter's config: a valid IPv4 VIP and the IPv6 selector left at "none".
		$this->assertSame([TRUE, null], pfb_validate_vips('opt-double', '_vip_test_4', 'none'));
	}

	public function testIpv6NoneValidatesLikeAnEmptyIpv6Selection(): void
	{
		$this->assertSame(pfb_validate_vips('opt-double', '_vip_test_4', ''), pfb_validate_vips('opt-double', '_vip_test_4', 'none'));
	}

	/** The block page, its NAT and its rules need the IPv4 VIP: an IPv6 VIP alone is refused, and says so (issue #4334). */
	public function testAnIpv6VipWithoutAnIpv4VipIsRefused(): void
	{
		foreach (['none', '', NULL] as $vip4) {
			$this->assertSame(
				[FALSE, 'an IPv4 VIP is required, an IPv6 VIP alone cannot serve the block page'],
				pfb_validate_vips('opt-double', $vip4, '_vip_test_6')
			);
		}
		$this->assertSame([TRUE, null], pfb_validate_vips('opt-double', '_vip_test_4', '_vip_test_6'), 'both together are fine');
	}

	public function testNoneForBothFamiliesIsNoVipConfigured(): void
	{
		$this->assertSame([FALSE, 'no VIP configured'], pfb_validate_vips('opt-double', 'none', 'none'));
	}

	public function testRealVipIdsAreStillCheckedNextToNone(): void
	{
		// A deleted id and a wrong-interface id still fail, with the other family at 'none'.
		$this->assertSame(
			[FALSE, 'IPv6 VIP _vip_gone_b no longer exists in Firewall > Virtual IPs'],
			pfb_validate_vips('opt-double', 'none', '_vip_gone_b')
		);
		$this->assertSame([FALSE, 'IPv4 VIP not found on interface lo0'], pfb_validate_vips('lo0', '_vip_test_4', 'none'));
	}

	// --- pfb_dnsbl_vip_missing / the DNSBL page's stale-VIP warning ---

	public function testNoneIsNotAMissingVip(): void
	{
		$this->assertFalse(pfb_dnsbl_vip_missing('none'));
		$this->assertTrue(pfb_dnsbl_vip_missing('_vip_gone_a'), 'a deleted id is still missing');
	}

	public function testTheStaleVipWarningIgnoresNone(): void
	{
		$this->assertSame('', pfb_dnsbl_stale_vip_warning(PfbToggle::Off, '_vip_test_4', 'none', TRUE));
		$this->assertSame('', pfb_dnsbl_stale_vip_warning(PfbToggle::Off, 'none', 'none', TRUE));
	}

	// --- the wizard's step 4 slice ---

	public function testTheWizardStoresNoneAsAnEmptyVipId(): void
	{
		$settings = pfb_wizard_dnsvip_settings(FALSE, '_vip1', 'none');
		$this->assertSame('_vip1', $settings['pfb_dnsvip4'], 'a real IPv4 VIP id is written through');
		$this->assertSame('', $settings['pfb_dnsvip6'], "the IPv6 selector's 'none' is stored as ''");

		$both = pfb_wizard_dnsvip_settings(FALSE, 'none', 'none');
		$this->assertSame('', $both['pfb_dnsvip4']);
		$this->assertSame('', $both['pfb_dnsvip6']);
	}
}
