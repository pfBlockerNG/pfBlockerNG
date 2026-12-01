<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: Core is the truth of whether pfB-DNS serves, and says so through the ready file its gateway writes once it serves and
 * removes at stop (--ready-file): pfB-DNS runs while Core's pid file names a live process and the ready file names that same pid.
 * Nothing else is asked of Core: its API may not answer at all.
 */
#[CoversFunction('pfb_dns_proxy_running')]
final class PfbDnsRunningReadyMarkerTest extends TestCase
{
	private string $dir;
	private array $saved = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'pfb_test_valid_pids'] as $name) {
			$this->saved[$name] = $GLOBALS[$name] ?? NULL;
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_running_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0700, TRUE);
		// No Core API: a socket nothing listens on
		$GLOBALS['pfb']['core_socket'] = "{$this->dir}/no_core.sock";
		$GLOBALS['pfb']['dns_proxy_pidfile'] = "{$this->dir}/pfb_core.pid";
		$GLOBALS['pfb']['dns_proxy_ready'] = "{$this->dir}/pfb_dns_ready";
		file_put_contents($GLOBALS['pfb']['dns_proxy_pidfile'], "4242\n");
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = TRUE;
		$GLOBALS['pfb_test_valid_pids'][$GLOBALS['pfb']['dns_proxy_pidfile']] = TRUE;
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	public function testAGatewayWhoseReadyFileNamesCoresLivePidRunsWithoutAskingCore(): void
	{
		file_put_contents($GLOBALS['pfb']['dns_proxy_ready'], "4242\n");

		$this->assertTrue(pfb_dns_proxy_running(), 'Core lives and its gateway published the ready file: pfB-DNS runs');
	}

	public function testNoReadyFileIsNoRunningGateway(): void
	{
		file_put_contents($GLOBALS['pfb']['dns_proxy_ready'], "4242\n");
		$this->assertTrue(pfb_dns_proxy_running(), 'before: the ready file names Core');

		unlink($GLOBALS['pfb']['dns_proxy_ready']);

		$this->assertFalse(pfb_dns_proxy_running(), 'a gateway that stopped or never served has no ready file');
	}

	public function testAReadyFileAnEarlierCoreLeftIsNoRunningGateway(): void
	{
		file_put_contents($GLOBALS['pfb']['dns_proxy_ready'], "4141\n");

		$this->assertFalse(pfb_dns_proxy_running(), 'the ready file names another pid than the live Core');
	}

	public function testADeadCoreRunsNoGatewayWhateverItsReadyFileSays(): void
	{
		file_put_contents($GLOBALS['pfb']['dns_proxy_ready'], "4242\n");
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = FALSE;
		$GLOBALS['pfb_test_valid_pids'][$GLOBALS['pfb']['dns_proxy_pidfile']] = FALSE;

		$this->assertFalse(pfb_dns_proxy_running());
	}
}
