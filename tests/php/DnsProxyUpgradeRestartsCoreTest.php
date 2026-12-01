<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- a package upgrade replaces pfb-core's binary, which the running Core does not: the installer restarts Core itself
 * through its rc script, also while Core serves pfB-DNS (its stop kept it serving across the upgrade), never only its gateway inside
 * the Core that still runs the old binary.
 */
final class DnsProxyUpgradeRestartsCoreTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	public function testAnUpgradeInstallRestartsTheCoreThatServesPfbDnsOnTheNewBinary(): void
	{
		// Given a moved Resolver whose gateway the Core that survived the upgrade serves
		$this->activate(TRUE);
		$this->behaviour = 'serves';
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->upgradeInstallState();
		$GLOBALS['pfb_test_mwexec'] = [];

		// When the installer's DNS proxy block runs
		$this->runInstallProxyBlock();

		// Then Core itself was restarted through its rc script
		$this->assertContains(PFB_DNS_PROXY_RCFILE . ' restart', $GLOBALS['pfb_test_mwexec'], 'Core restarts on the new binary');
		$this->assertTrue(pfb_dns_proxy_ready(), 'and pfB-DNS serves again');
	}
}
