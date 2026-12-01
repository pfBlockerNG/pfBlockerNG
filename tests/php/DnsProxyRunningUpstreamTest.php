<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3560 -- an orphaned Resolver (our block, no snapshot) must not override what the running gateway does: the Service line reads what
 * the proxy and its Unbound backend really do (issue #4352: Unbound running is the backend), while the mode says recovery is required.
 */
#[CoversFunction('pfb_dns_status')]
final class DnsProxyRunningUpstreamTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const SAVED = 'installedpackages/pfblockerngdns/config/0/pfb_dns_saved';
	private const ORPHAN_RC = "#!/bin/sh\n# refused: the Resolver carries our block and its snapshot is gone\n";

	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_interface_ip', 'pfb_test_rcfile_dir'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
	}

	protected function tearDown(): void
	{
		$this->tearDownUpstreamFixture();
		$this->clearProxyFiles();
		@unlink(PFB_DNS_PROXY_RCFILE);
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
	}

	/** A live gateway (child pid 4242, marker published) with the applied upstream (NULL: malformed missing endpoint). */
	private function runningGateway(?string $upstream = '127.0.0.1:5353'): void
	{
		$this->proxyServes();
		$this->seedRunningGateway('4242', $upstream);
	}

	/** Our block in the Resolver with no snapshot to put back, and pfB-DNS on: the orphaned state the status reads as recovery. */
	private function orphanedResolver(): void
	{
		$GLOBALS['config']['unbound'] = [
			'active_interface' => 'lo0',
			'custom_options'   => base64_encode("server:\n# pfBlockerNG DNS proxy\nport: 5354\n# end pfBlockerNG DNS proxy"),
		];
		config_set_path(self::SAVED, '');
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::On;
	}

	public function testAnOrphanedResolverWithAHealthyRunningGatewayReadsRunningInRecoveryMode(): void
	{
		$this->orphanedResolver();
		$this->runningGateway('127.0.0.1:5353');
		file_put_contents(PFB_DNS_PROXY_RCFILE, self::ORPHAN_RC);
		$this->seedUnbound();

		$status = pfb_dns_status();

		$this->assertSame('Running', $status['service'], 'the service is what the proxy really does');
		$this->assertStringStartsWith('Recovery required', $status['mode']);
	}

	public function testAnOrphanedResolverWithADeadBackendNamesTheBackendNotRunning(): void
	{
		$this->orphanedResolver();
		config_set_path('unbound/enable', '');
		$this->runningGateway('127.0.0.1:5353');
		file_put_contents(PFB_DNS_PROXY_RCFILE, self::ORPHAN_RC);
		$this->seedUnbound(alive: FALSE);

		$this->assertSame('Resolver backend not answering: Unbound is not running, so pfB-DNS forwards to the fallback DNS servers', pfb_dns_status()['service']);
	}
}
