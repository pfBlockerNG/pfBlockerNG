<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** The answer to a blocked name and the logging of the block in the field registry: their defaults, and that every stored choice survives (issues #3288, #6583). */
final class DnsblBlockingModesTest extends TestCase
{
	private const DNSBL_SECTION = 'installedpackages/pfblockerngdnsblsettings/config/0';

	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
	}

	/** @return array{0: mixed, 1: mixed} the two cells after the registry pass over $stored, which a second pass leaves as they are */
	private function passed(array $stored): array
	{
		$sections = [self::DNSBL_SECTION => $stored];
		$after = array_replace($sections, pfb_registry_pass($sections));
		$this->assertSame([], pfb_registry_pass($after), 'a second pass changes nothing');
		return [$after[self::DNSBL_SECTION]['block_response'] ?? NULL, $after[self::DNSBL_SECTION]['block_log'] ?? NULL];
	}

	public function testANewAndAnExistingInstallationGetTheNullAddressLogged(): void
	{
		$this->assertSame(['null', 'on'], $this->passed([]));
		$this->assertSame(['null', 'on'], $this->passed(['pfb_dnsbl' => 'on']));
		$this->assertSame(['null', 'on'], $this->passed(['pfb_dnsbl' => 'on', 'block_response' => '', 'block_log' => '']));
	}

	/** @return array<string, array{0: string, 1: string}> */
	public static function choices(): array
	{
		$choices = [];
		foreach (PFB_DNSBL_BLOCK_RESPONSES as $response) {
			foreach (['on', 'off'] as $log) {
				$choices["{$response}, {$log}"] = [$response, $log];
			}
		}
		return $choices;
	}

	#[DataProvider('choices')]
	public function testAStoredChoiceSurvivesThePassAndTheGateway(string $response, string $log): void
	{
		$this->assertSame([$response, $log], $this->passed(['pfb_dnsbl' => 'on', 'block_response' => $response, 'block_log' => $log]));

		PfbConfig::write('dnsbl/block_response', $response);
		PfbConfig::write('dnsbl/block_log', $log);
		$this->assertSame([$response, $log], [PfbConfig::read('dnsbl/block_response'), PfbConfig::read('dnsbl/block_log')]);
		$this->assertSame(['block_response' => $response, 'block_log' => $log], config_get_path(self::DNSBL_SECTION), 'stored as the words');

		PfbConfig::writeSection(self::DNSBL_SECTION, ['top1m_source' => 'cisco'] + PfbConfig::readSection(self::DNSBL_SECTION));
		$this->assertSame([$response, $log], [PfbConfig::read('dnsbl/block_response'), PfbConfig::read('dnsbl/block_log')], 'the save of another field');
	}

	public function testNullPolicyValueDoesNotMakeCurrentConfigurationLegacy(): void
	{
		$policy = pfb_dnsbl_policy_config(['global_log_mode' => NULL, 'block_response' => 'null'], []);

		$this->assertFalse($policy['legacy'], 'a present policy key must not reactivate legacy projection');
		$this->assertSame(PfbDnsblGlobalMode::Default, $policy['mode']);
		$this->assertSame(['nxdomain', FALSE], pfb_dnsbl_effective_block(['block_response' => 'nxdomain', 'block_log' => 'off'], $policy),
			'invalid current policy must not force the global answer onto a group with its own');
	}

	public function testLegacyZeroStringDoesNotActivateAnOverride(): void
	{
		$policy = pfb_dnsbl_policy_config(['global_log' => '0'], []);

		$this->assertSame(PfbDnsblGlobalMode::Default, $policy['mode']);
		$this->assertSame(['nxdomain', FALSE], pfb_dnsbl_effective_block(['logging' => 'nxdomain'], $policy), 'legacy falsy global values must not mask the choice of a group');
	}
}
