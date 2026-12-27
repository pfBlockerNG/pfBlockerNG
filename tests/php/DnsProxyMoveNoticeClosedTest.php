<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: a refused runtime move's notice stands while pfB-DNS wants Unbound mode, and the apply closes it once pfB-DNS no longer
 * does (pfb_dns_proxy_unbound_serves(): here, pfB-DNS turned off), whether or not the Outpost asks for Unbound back again.
 */
#[CoversFunction('pfb_unbound_python')]
#[CoversFunction('pfb_core_dns_notice')]
final class DnsProxyMoveNoticeClosedTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';
	private const PFB_DNS = 'installedpackages/pfblockerngdns/config/0';

	private string $tmp;
	private bool $hadPfb = FALSE;
	private bool $hadConfig = FALSE;
	private bool $hadG = FALSE;
	private array $originalPfb = [];
	private array $originalConfig = [];
	private array $originalG = [];

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->hadG = array_key_exists('g', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->originalConfig = $GLOBALS['config'] ?? [];
		$this->originalG = $GLOBALS['g'] ?? [];
		$GLOBALS['config'] = [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_proxy_gate_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'logdir'          => $this->tmp,
			'log'             => "{$this->tmp}/pfb.log",
			'errlog'          => "{$this->tmp}/pfb.err",
			'dnsbldir'        => $this->tmp,
			'unbound_py_sources' => "{$this->tmp}/pfb_sources.json",
		]);
		unset($GLOBALS['pfb']['dnsbl_python_unmount']);
		$this->useMountState(TRUE);
		$this->seedPackageConfig(FALSE);
		DnsProxyCertificateFixtures::seedResolver($this->tmp);
	}

	protected function tearDown(): void
	{
		@unlink(PFB_DNS_PROXY_RCFILE);
		unset($GLOBALS['pfb_test_mwexec_hook'], $GLOBALS['pfb_test_mwexec']);
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->originalConfig;
		} else {
			unset($GLOBALS['config']);
		}
		if ($this->hadG) {
			$GLOBALS['g'] = $this->originalG;
		} else {
			unset($GLOBALS['g']);
		}
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_valid_pids'], $GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_write_config_result'],
			$GLOBALS['pfb_test_config_read_hook'], $GLOBALS['pfb_test_config_read_calls']);
		rmdir_recursive($this->tmp);
	}

	/** Answers the mount probe pfb_unbound_python() runs: "already mounted", or "nothing mounted". */
	private function useMountState(bool $mounted): void
	{
		$out = $mounted ? "printf '%s\\n' mounted" : 'exit 0';
		file_put_contents("{$this->tmp}/grep_double", "#!/bin/sh\n{$out}\n");
		chmod("{$this->tmp}/grep_double", 0755);
		$GLOBALS['pfb']['grep'] = "{$this->tmp}/grep_double";
	}

	private function seedPackageConfig(bool $proxy): void
	{
		PfbConfig::writeSectionSystem('installedpackages/pfblockerng/config/0', [
			'pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0', 'enable_cb' => 'on',
		]);
		PfbConfig::writeSectionSystem('installedpackages/pfblockerngipsettings/config/0', [
			'suppression' => '', 'asn_token' => '', 'maxmind_account' => '',
			'maxmind_key' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
		]);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		PfbConfig::writeSectionSystem(self::DNSBL, [
			'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
			'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '',
			'pfb_cname' => '', 'tld_allow' => '', 'tld_wildcard' => '',
			'pfb_gp' => '', 'pfb_gp_bypass_list' => '', 'whitelist' => '', 'pfb_py_nolog' => '', 'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '',
			'pfb_dnsbl' => '', 'pfb_dnsvip_auto' => '', 'dnsbl_interface' => 'lo0',
		]);
		PfbConfig::writeSectionSystem(self::PFB_DNS, ['pfb_dns' => $proxy ? 'on' : '']);
		$GLOBALS['pfb']['dnsbl_control'] = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_control_legacy'] = PfbToggle::Off;
	}

	private function setProxy(bool $on): void
	{
		PfbConfig::writeSystem('dns/pfb_dns', $on ? PfbToggle::On : PfbToggle::Off);
	}

	/** The user's Resolver before the proxy touched it: DoT on, two LAN interfaces, own options. */
	private static function originalResolver(): array
	{
		return [
			'enable'           => '',
			'dnssec'           => '',
			'sslcertref'       => 'cert123',
			'tlsport'          => '853',
			'port'             => '53',
			'active_interface' => 'lan,opt1',
			'enablessl'        => '',
			'custom_options'   => base64_encode("do-ip6: no\nprefetch: yes"),
		];
	}

	public function testTheApplyClosesARefusedMovesNoticeOncePfbDnsIsOff(): void
	{
		// Given a refused move's notice, and pfB-DNS then turned off
		pfb_core_dns_notice('pfB-DNS: the DNS Resolver\'s Custom Options contain "port:"', PFB_DNS_MOVE_NOTICE, '/services_unbound.php');
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->setProxy(FALSE);

		// When the apply runs
		pfb_unbound_python('enabled');

		// Then the notice is gone
		$this->assertFalse(pfb_dns_proxy_unbound_serves(), 'premise: pfB-DNS does not want Unbound mode');
		$this->assertSame([], array_values(array_filter($GLOBALS['pfb_test_file_notices'], static fn (array $n): bool => $n['id'] === PFB_DNS_MOVE_NOTICE)));
	}

	public function testTheApplyKeepsARefusedMovesNoticeWhilePfbDnsWantsUnboundMode(): void
	{
		pfb_core_dns_notice('pfB-DNS: the DNS Resolver\'s Custom Options contain "port:"', PFB_DNS_MOVE_NOTICE, '/services_unbound.php');
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->setProxy(TRUE);

		pfb_unbound_python('enabled');

		$this->assertTrue(pfb_dns_proxy_unbound_serves(), 'premise: pfB-DNS wants Unbound mode');
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	/** @return array<string, array{0: bool, 1: list<string>}> */
	public static function removals(): array
	{
		return ['the script is removed' => [TRUE, []], 'config.xml refuses the write' => [FALSE, [PFB_DNS_MOVE_NOTICE]]];
	}

	/**
	 * issue #6181: the notice that the next Update removes the package's own script goes with that script. Left standing, it would ask for
	 * an Update that has run, and keep the startup check from reporting why pfB-DNS does not serve now.
	 *
	 * @param list<string> $notices
	 */
	#[DataProvider('removals')]
	public function testTheApplyThatRemovesThePackagesOwnScriptClosesItsNotice(bool $written, array $notices): void
	{
		// Given an upgraded box whose Resolver still names the module, and the refused move's notice
		$GLOBALS['config']['unbound'] = self::originalResolver() + ['python' => '', 'python_order' => 'pre_validator', 'python_script' => 'pfb_unbound'];
		$this->setProxy(TRUE);
		$this->assertNull(pfb_dns_resolver_takeover());
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'), 'premise: the notice stands');
		$GLOBALS['pfb_test_write_config_result'] = $written ? NULL : -1;

		// When the apply runs
		pfb_unbound_python('enabled');

		$this->assertSame($notices, array_values(array_intersect(array_column($GLOBALS['pfb_test_file_notices'], 'id'), [PFB_DNS_MOVE_NOTICE])));
	}

	/** Issue #4450: pfB-DNS's logs are Core's, which creates them in its own folder; the apply creates none of them. */
	public function testTheApplyCreatesNoneOfPfbDnsLogs(): void
	{
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->setProxy(TRUE);

		pfb_unbound_python('enabled');

		foreach (['dnsbl.log', 'dns_reply.log', 'py_error.log'] as $log) {
			$this->assertFileDoesNotExist("{$this->tmp}/{$log}");
		}
	}
}
