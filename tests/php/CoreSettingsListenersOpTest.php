<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: the settings adapter's `listeners` op, what the Outpost binds for Core without reading the whole settings: pfB-DNS's
 * own settings, its switch and pfBlockerNG's, the DNS platform data, and the address of Core's one SPOA listener while pfBlockerNG's
 * or CrowdSec's SPOA is on ('' for none).
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_spoa_listen_address')]
final class CoreSettingsListenersOpTest extends TestCase
{
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_core_listeners_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['dns_proxy_restoring'] = "{$this->dir}/restoring";
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb']] = $this->saved;
		rmdir_recursive($this->dir);
	}

	private function listeners(array $request = ['version' => 1, 'op' => 'listeners']): array
	{
		return pfb_core_settings_backend($request, "{$this->dir}/node_exporter", static fn(): array => []);
	}

	/** @return iterable<string, array{0: string, 1: string, 2: string, 3: string, 4: string}> */
	public static function spoaSettings(): iterable
	{
		yield 'both off: none'                         => ['', 'on', '', '127.0.0.1:10095', ''];
		yield 'pfBlockerNG lists: its address'         => ['on', '', '', '127.0.0.1:10095', '127.0.0.1:10095'];
		yield 'CrowdSec alone: its address'            => ['', 'on', 'on', 'unix:/var/run/pfb_spoa.sock', 'unix:/var/run/pfb_spoa.sock'];
		yield 'CrowdSec SPOA with CrowdSec off: none'  => ['', '', 'on', '127.0.0.1:10095', ''];
		yield 'both: one address'                      => ['on', 'on', 'on', '[::1]:10095', '[::1]:10095'];
		yield 'an address that is not valid: default'  => ['on', '', '', '0.0.0.0:10095', PFB_CORE_SPOA_DEFAULT_LISTEN];
	}

	#[DataProvider('spoaSettings')]
	public function testTheSpoaAddressIsSetWhileEitherCheckIsOn(string $ipSpoa, string $crowdsec, string $crowdsecSpoa, string $listen, string $want): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerngipsettings']['config'][0] = ['spoa_enable' => $ipSpoa, 'spoa_listen' => $listen];
		$GLOBALS['config']['installedpackages']['pfblockerngcrowdsec']['config'][0] = ['enable' => $crowdsec, 'spoa_enable' => $crowdsecSpoa];

		$reply = $this->listeners();

		$this->assertSame($want, $reply['listeners']['spoa'] ?? NULL, json_encode($reply));
	}

	public function testItAnswersPfbDnsSettingsSwitchesAndPlatformData(): void
	{
		PfbConfig::write('dns/pfb_dns', 'on');
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');

		$reply = $this->listeners();

		$this->assertSame(1, $reply['version'] ?? NULL, json_encode($reply));
		$this->assertSame(['pfbdns', 'pfbDns', 'enabled', 'spoa', 'dns'], array_keys($reply['listeners']));
		$this->assertSame(pfb_core_pfbdns_settings(), $reply['listeners']['pfbdns']);
		$this->assertSame('standalone', $reply['listeners']['pfbdns']['mode']);
		$this->assertTrue($reply['listeners']['pfbDns'], 'pfB-DNS is on');
		$this->assertFalse($reply['listeners']['enabled'], 'pfBlockerNG is off');
		$this->assertSame(json_encode(pfb_core_dns_platform()), json_encode($reply['listeners']['dns']), 'the dns op\'s platform data, as it goes on the wire');
		$this->assertArrayNotHasKey('settings', $reply, 'the op is not a settings read');
	}

	public function testARequestWithMoreThanTheOpIsRefused(): void
	{
		$reply = $this->listeners(['version' => 1, 'op' => 'listeners', 'action' => 'stop']);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertArrayNotHasKey('listeners', $reply);
	}
}
