<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class PfbDnsAppliedStatusMixedCaseTest extends TestCase
{
	public function testActualGoCasePreservingAdvertisementIsAcceptedWithoutChangingItsTarget(): void
	{
		$saved = [$GLOBALS['pfb'], $GLOBALS['config'] ?? NULL, $GLOBALS['pfb_test_valid_pids'] ?? []];
		$dir = sys_get_temp_dir() . '/pfb-applied-case-' . uniqid();
		mkdir($dir);
		try {
			$GLOBALS['pfb']['dns_proxy_pidfile'] = "{$dir}/pid";
			// pfB-DNS serves in Unbound mode (issue #4303): pfBlockerNG, pfB-DNS and the Resolver on
			$GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
			$GLOBALS['pfb_test_valid_pids']["{$dir}/pid"] = TRUE;
			file_put_contents("{$dir}/pid", "4242\n");
			$GLOBALS['config'] = [];
			// Captured from the real Go status (its first line); only PID/executable identify the PHP harness instead of the Go test process.
			$wire = (string) file_get_contents(__DIR__ . '/support/AppliedStatusMixedCase.wire');
			pfb_test_dns_set(['state' => 'serving', 'raw' => json_decode(explode("\n", $wire, 2)[0], TRUE, 16, JSON_THROW_ON_ERROR)]);
			$status = pfb_dns_status();
			$this->assertSame('dns.example', $status['name'], 'Case-preserving DNS target must not make valid applied state unavailable');
			$this->assertSame('matched', $status['ddr']['rows'][0]['state']);
			$this->assertStringContainsString('dot DNS.example:43405', $status['ddr']['rows'][0]['reason']);
			$this->assertStringContainsString('dot DNS.example:43405', pfb_dns_status_panel($status));
		} finally {
			pfb_test_dns_reset();
			[$GLOBALS['pfb'], $GLOBALS['config'], $GLOBALS['pfb_test_valid_pids']] = $saved;
			rmdir_recursive($dir);
		}
	}
}
