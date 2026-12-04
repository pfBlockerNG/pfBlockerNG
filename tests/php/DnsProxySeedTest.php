<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3538 -- pfB-DNS owns its listener settings. The interface, the DoT on/port/interface, the certificate and the
 * DoH/DoQ interface lists are seeded once, from the DNS Resolver, which config.xml keeps as the admin set it (issue #4303). A
 * later Resolver change never reaches them, and a seed never overwrites a stored value.
 */
#[CoversFunction('pfb_dns_proxy_seed_values')]
#[CoversFunction('pfb_dns_proxy_setting')]
#[CoversFunction('pfb_dns_proxy_seed')]
final class DnsProxySeedTest extends TestCase
{
	private const GLOBALS = ['pfb', 'config', 'pfb_test_write_config_calls', 'pfb_test_file_notices', 'pfb_test_interface_mtu',
		'pfb_test_interfaces', 'pfb_test_configured_ipv6', 'pfb_test_interface_subnetv6'];

	private string $tmp;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_seed_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
			'logdir' => $this->tmp, 'log' => "{$this->tmp}/pfb.log", 'errlog' => "{$this->tmp}/pfb.err",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_interface_mtu'] = ['lan' => '1500', 'opt1' => '1500', 'lo0' => '16384'];
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN', 'opt1' => 'OPT1'];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['opt1' => '64'];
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
		$this->savedGlobals = [];
		rmdir_recursive($this->tmp);
	}

	/**
	 * A box as pfSense keeps it: the Resolver's own keys (absent keys are left out) and the pfB-DNS section.
	 *
	 * @param array<string,mixed>  $unbound
	 * @param array<string,string> $dns     leaf => stored value, routed to the local or shared pfB-DNS section
	 */
	private function seedBox(array $unbound, array $dns = []): void
	{
		$GLOBALS['config'] = [
			'unbound' => $unbound + ['enable' => '', 'port' => '53', 'custom_options' => base64_encode("do-ip6: no\nprefetch: yes")],
			'installedpackages' => [
				'pfblockerngdns' => ['config' => [0 => array_diff_key($dns, array_flip(PFB_DNS_SHARED_FIELDS))]],
				'pfblockerngdnssettings' => ['config' => [0 => array_intersect_key($dns, array_flip(PFB_DNS_SHARED_FIELDS))]],
			],
		];
	}

	/** The seed of a Resolver with these values: one interface list for the listener and the three lists. */
	private static function expect(string $interface, PfbToggle $dot, string $port, string $cert): array
	{
		return [
			'pfb_dns_interface' => $interface,
			'pfb_dns_dot' => $dot,
			'pfb_dns_dot_port' => $port,
			'pfb_dns_sslcertref' => $cert,
			'pfb_dns_dot_interface' => $interface,
			'pfb_dns_doh_interface' => $interface,
			'pfb_dns_doq_interface' => $interface,
		];
	}

	/** @param array<string,mixed> $expected the values pfb_dns_proxy_seed_values() must return, whatever their order */
	private function assertSeedValues(array $expected): void
	{
		$actual = pfb_dns_proxy_seed_values();
		ksort($actual);
		ksort($expected);
		$this->assertSame($expected, $actual);
	}

	private function writes(): int
	{
		return count($GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	// -----------------------------------------------------------------------
	// The seed values, from the live Resolver
	// -----------------------------------------------------------------------

	public function testAnUnmovedResolverSeedsEveryListenerSettingFromItsLiveValues(): void
	{
		// Given a Resolver on two LANs with SSL on, a TLS port and a certificate, not moved yet.
		$this->seedBox(['active_interface' => 'lan,opt1', 'enablessl' => 'on', 'tlsport' => '8853', 'sslcertref' => 'abc']);

		// Then the seed is the Resolver's own listener.
		$this->assertSeedValues(self::expect('lan,opt1', PfbToggle::On, '8853', 'abc'));
	}

	/** @return array<string,array{0:?string}> the live active_interface: absent and empty both mean every interface */
	public static function unsetInterfaces(): array
	{
		return ['absent' => [NULL], 'empty' => ['']];
	}

	#[DataProvider('unsetInterfaces')]
	public function testAnUnmovedResolverWithoutInterfacesOrTlsSeedsAllWithDotOff(?string $active): void
	{
		// Given a Resolver with no interface list, no SSL and no TLS port.
		$this->seedBox($active === NULL ? [] : ['active_interface' => $active]);

		// Then the seed listens on every interface, DoT is off, and the port is the 853 default.
		$this->assertSeedValues(self::expect('all', PfbToggle::Off, '853', ''));
	}

	/** @return array<string,array{0:mixed}> TLS ports that are not a 1-65535 decimal: each seeds the 853 default */
	public static function unusableTlsPorts(): array
	{
		return [
			'zero'                 => ['0'],
			'above the port range' => ['65536'],
			'not a number'         => ['abc'],
			'padded with a space'  => [' 853'],
			'not a scalar'         => [['853']],
		];
	}

	#[DataProvider('unusableTlsPorts')]
	public function testAnUnusableTlsPortSeedsTheDefault(mixed $tlsport): void
	{
		$this->seedBox(['active_interface' => 'lan', 'enablessl' => 'on', 'tlsport' => $tlsport, 'sslcertref' => 'abc']);

		$this->assertSeedValues(self::expect('lan', PfbToggle::On, '853', 'abc'));
	}

	public function testAnInterfaceListIsReducedToItsDistinctTokens(): void
	{
		// Given the list " lan , ,opt1 " as the Resolver holds it (padding, empty words and no duplicate).
		$this->seedBox(['active_interface' => ' lan , ,opt1 ', 'enablessl' => 'on']);

		$this->assertSeedValues(self::expect('lan,opt1', PfbToggle::On, '853', ''));
	}

	public function testANonScalarLiveInterfaceCountsAsUnsetAndSeedsAll(): void
	{
		// Given a live active_interface that is an array (not a string).
		$this->seedBox(['active_interface' => ['lan'], 'enablessl' => 'on']);

		// Then it is read as unset: every interface, and no type error.
		$this->assertSeedValues(self::expect('all', PfbToggle::On, '853', ''));
	}

	public function testANonScalarCertificateCountsAsEmpty(): void
	{
		$this->seedBox(['active_interface' => 'lan', 'sslcertref' => ['abc']]);

		$this->assertSeedValues(self::expect('lan', PfbToggle::Off, '853', ''));
	}

	public function testAStoredInterfaceSkipsTheGroupAndOnlyFillsTheEmptyLists(): void
	{
		// Given the listener interface already stored (so the group is done) and the DoH list empty.
		$this->seedBox(['active_interface' => 'lan'], [
			'pfb_dns_interface' => 'opt1', 'pfb_dns_doh_interface' => '',
			'pfb_dns_dot_interface' => 'lan', 'pfb_dns_doq_interface' => 'lan',
		]);

		// Then only the DoH list is seeded, from the stored interface.
		$this->assertSeedValues(['pfb_dns_doh_interface' => 'opt1']);
	}

	public function testTheSeedIsWrittenOnceAndALaterResolverChangeDoesNotReachIt(): void
	{
		// Given an unseeded box with the Resolver on lan.
		$this->seedBox(['active_interface' => 'lan', 'enablessl' => 'on', 'tlsport' => '853', 'sslcertref' => 'abc']);
		$this->assertSame('', PfbConfig::read('dns/pfb_dns_interface'), 'before: not seeded');

		// When the first seed runs.
		$this->assertTrue(pfb_dns_proxy_seed(), 'the first seed writes');

		// Then the stored values are the Resolver's values at that time.
		$this->assertSame('lan', PfbConfig::read('dns/pfb_dns_interface'));
		$this->assertSame(PfbToggle::On, PfbConfig::read('dns_shared/pfb_dns_dot'));

		// When the Resolver then changes (interface and SSL), the stored values hold.
		$this->assertSame('lan', config_get_path('unbound/active_interface'), 'before the change: the Resolver is on lan');
		config_set_path('unbound/active_interface', 'opt1');
		config_del_path('unbound/enablessl');
		$this->assertFalse(pfb_dns_proxy_seed(), 'the second seed writes nothing');
		$this->assertSame('lan', PfbConfig::read('dns/pfb_dns_interface'));
		$this->assertSame(PfbToggle::On, PfbConfig::read('dns_shared/pfb_dns_dot'));
	}

	// -----------------------------------------------------------------------
	// The served value: the seed on an unseeded box, the stored value once seeded
	// -----------------------------------------------------------------------

	public function testASettingIsTheSeedValueOnAnUnseededBoxWithoutWritingIt(): void
	{
		$this->seedBox(['active_interface' => 'lan', 'enablessl' => 'on', 'tlsport' => '8853', 'sslcertref' => 'abc']);
		$writes = $this->writes();
		$this->assertSame('', PfbConfig::read('dns/pfb_dns_interface'), 'before: not seeded');

		$this->assertSame('8853', pfb_dns_proxy_setting('pfb_dns_dot_port'), 'the seed value');
		$this->assertSame(PfbToggle::On, pfb_dns_proxy_setting('pfb_dns_dot'), 'the seed value');

		$this->assertNull(config_get_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_dot_port'), 'not written: the key stays absent');
		$this->assertSame('', PfbConfig::read('dns/pfb_dns_interface'), 'not written: still unseeded');
		$this->assertSame($writes, $this->writes(), 'no write_config');
	}

	public function testASettingIsTheStoredValueOnceTheBoxIsSeeded(): void
	{
		// Given a seeded box whose stored port differs from what the live Resolver would seed now.
		$this->seedBox(['active_interface' => 'lan', 'enablessl' => 'on', 'tlsport' => '8853', 'sslcertref' => 'abc'], [
			'pfb_dns_interface' => 'opt1', 'pfb_dns_dot' => 'off', 'pfb_dns_dot_port' => '8443',
			'pfb_dns_dot_interface' => 'opt1', 'pfb_dns_sslcertref' => 'def', 'pfb_dns_doh_interface' => 'opt1',
			'pfb_dns_doq_interface' => 'opt1',
		]);

		$this->assertSame('8443', pfb_dns_proxy_setting('pfb_dns_dot_port'));
		$this->assertSame(PfbToggle::Off, pfb_dns_proxy_setting('pfb_dns_dot'));
		$this->assertSame('opt1', pfb_dns_proxy_setting('pfb_dns_interface'));
	}
}
