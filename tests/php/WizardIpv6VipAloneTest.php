<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #6255: with Auto VIP off, the setup wizard stored an IPv6 VIP and no IPv4 VIP.
 * The DNSBL page refuses that pair, because the block page needs the IPv4 address. The DNSBL
 * step shows that same message and stays there, and Finish does not store the pair either.
 * Both left at "none", an IPv4 VIP alone, and Auto VIP on stay as they are.
 */
final class WizardIpv6VipAloneTest extends TestCase
{
	private const MESSAGE = 'DNSBL: an IPv4 VIP is required, an IPv6 VIP alone cannot serve the block page';

	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['stepid', 'input_errors', '_POST', 'config', 'pfb_test_vip_list', 'pfb_test_write_config_hook'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? null];
		}
		$GLOBALS['input_errors'] = [];
		$GLOBALS['stepid'] = 2;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_vip_list'] = ['_vip_test_6' => '2001:db8::10', '_vip_test_4' => '203.0.113.10'];
		unset($GLOBALS['pfb_test_specialnet'], $GLOBALS['pfb_test_configured_subnets'], $GLOBALS['pfb_test_write_config_hook']);
		config_del_path('pfblockerng_wizard');
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		unset($GLOBALS['pfb_test_specialnet'], $GLOBALS['pfb_test_configured_subnets']);
	}

	/** wizard.php stores the step's fields, then the step action runs. */
	private function postStep3(array $post): void
	{
		$_POST = $post + [
			'back' => '',
			'pfb_dnsvip_auto' => '',
			'pfb_dnsvip4' => 'none',
			'pfb_dnsvip6' => 'none',
			'pfb_dnsport' => '8081',
			'pfb_dnsport_ssl' => '8443',
		];
		config_set_path('pfblockerng_wizard/step3/pfb_dnsvip_auto', $_POST['pfb_dnsvip_auto']);
		config_set_path('pfblockerng_wizard/step3/pfb_dnsvip4', $_POST['pfb_dnsvip4']);
		config_set_path('pfblockerng_wizard/step3/pfb_dnsvip6', $_POST['pfb_dnsvip6']);
		step3_submitphpaction();
	}

	/** @return list<string> */
	private function errors(): array
	{
		return array_values(array_filter($GLOBALS['input_errors'], 'is_string'));
	}

	public function testStep3RefusesAnIpv6VipWithNoIpv4VipAndDoesNotKeepIt(): void
	{
		$this->postStep3(['pfb_dnsvip4' => 'none', 'pfb_dnsvip6' => '_vip_test_6']);

		$this->assertSame([self::MESSAGE], $this->errors());
		$this->assertSame(2, $GLOBALS['stepid'], 'the DNSBL step is shown again');
		$this->assertNull(config_get_path('pfblockerng_wizard/step3/pfb_dnsvip6'), 'Finish must not be able to copy the IPv6 VIP');
		$this->assertNull(config_get_path('pfblockerng_wizard/step3/pfb_dnsvip4'));
	}

	public function testBackAlsoRefusesAnIpv6VipAlone(): void
	{
		$this->postStep3(['back' => 'Back', 'pfb_dnsvip4' => 'none', 'pfb_dnsvip6' => '_vip_test_6']);

		$this->assertSame([self::MESSAGE], $this->errors());
		$this->assertSame(2, $GLOBALS['stepid'], 'Back does not leave the DNSBL step with this pair');
		$this->assertNull(config_get_path('pfblockerng_wizard/step3/pfb_dnsvip6'));
	}

	public function testStep4DoesNotStoreAnIpv6VipAlone(): void
	{
		config_set_path('pfblockerng_wizard/step3/pfb_dnsvip_auto', '');
		config_set_path('pfblockerng_wizard/step3/pfb_dnsvip4', 'none');
		config_set_path('pfblockerng_wizard/step3/pfb_dnsvip6', '_vip_test_6');
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', 'on');
		$GLOBALS['stepid'] = 4;
		$_POST = [];
		$GLOBALS['pfb_test_write_config_hook'] = static function (): void {
			throw new RuntimeException('wizard finish wrote the configuration');
		};

		try {
			step4_submitphpaction();
		} catch (RuntimeException $written) {
			$this->fail($written->getMessage());
		}

		$this->assertSame([self::MESSAGE], $this->errors());
		$this->assertSame(2, $GLOBALS['stepid'], 'the DNSBL step is shown, where the VIP can be changed');
		$this->assertNull(config_get_path('pfblockerng_wizard/step3/pfb_dnsvip4'));
		$this->assertNull(config_get_path('pfblockerng_wizard/step3/pfb_dnsvip6'));
		$this->assertSame('on', config_get_path('installedpackages/pfblockerng/config/0/enable_cb'), 'Finish did not rebuild the configuration');
		$this->assertNull(config_get_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsvip6'));
	}

	public function testAMissingIpv6VipAloneIsRefusedToo(): void
	{
		$this->postStep3(['pfb_dnsvip4' => 'none', 'pfb_dnsvip6' => '_vip_gone_b']);

		$this->assertSame(
			['DNSBL: IPv6 VIP _vip_gone_b no longer exists in Firewall > Virtual IPs'],
			$this->errors()
		);
		$this->assertSame(2, $GLOBALS['stepid']);
		$this->assertNull(config_get_path('pfblockerng_wizard/step3/pfb_dnsvip6'));
	}

	public function testBothNoneAndAnIpv4VipAloneStillPass(): void
	{
		$this->postStep3(['pfb_dnsvip4' => 'none', 'pfb_dnsvip6' => 'none']);
		$this->assertSame([], $this->errors());
		$this->assertSame('none', config_get_path('pfblockerng_wizard/step3/pfb_dnsvip6'), 'an empty pair is kept');

		$this->postStep3(['pfb_dnsvip4' => '_vip_test_4', 'pfb_dnsvip6' => 'none']);
		$this->assertSame([], $this->errors());
		$this->assertSame('_vip_test_4', config_get_path('pfblockerng_wizard/step3/pfb_dnsvip4'));
	}

	public function testAutoVipIgnoresAManualIpv6Vip(): void
	{
		$this->postStep3(['pfb_dnsvip_auto' => 'on', 'pfb_dnsvip4' => 'none', 'pfb_dnsvip6' => '_vip_test_6']);

		$this->assertSame([], $this->errors());
		$this->assertSame('_vip_test_6', config_get_path('pfblockerng_wizard/step3/pfb_dnsvip6'), 'Auto VIP does not use the manual ids');
	}
}
