<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: a DoH result says which HTTP version answered, DoH over HTTP/3 or over HTTP/2, never DoH alone, in the upstream state
 * and in the save-time certificate check. A row that forces its transport and whose handshake failed is shown as that transport
 * failing, with why and no mark (no certificate was read), not as "Not checked".
 */
#[CoversFunction('pfb_dns_transport_label')]
#[CoversFunction('pfb_dns_cert_check_panel')]
#[CoversFunction('pfb_dns_upstream_panel')]
final class PfbDnsTransportLabelsTest extends TestCase
{
	private const RED = 'fa-times-circle text-danger';

	public function testADoHResultNamesItsHTTPVersion(): void
	{
		$this->assertSame('DoH over HTTP/3', pfb_dns_transport_label('doh3'));
		$this->assertSame('DoH over HTTP/2', pfb_dns_transport_label('doh2'));
		$this->assertSame('DoH (HTTP/3 and HTTP/2)', pfb_dns_transport_label('doh'), 'a forced DoH that failed both versions');
		$html = pfb_dns_upstream_panel(['serving' => TRUE, 'routes' => [['route' => 'default', 'servers' => [
			['server' => 'doh://dns.example', 'transport' => 'doh2', 'up' => TRUE]]]]]);
		$this->assertStringContainsString('DoH over HTTP/2', $html, 'the upstream state names the version');
		$html = pfb_dns_cert_check_panel([['server' => 'auto://dns.example', 'host' => 'dns.example', 'addresses' => ['192.0.2.1'],
			'checked' => TRUE, 'failed' => FALSE, 'transport' => 'doh3', 'hostCovered' => TRUE]]);
		$this->assertStringContainsString('DoH over HTTP/3', $html, 'the check names the version it read');
	}

	public function testAForcedTransportWhoseHandshakeFailedIsShownFailing(): void
	{
		$html = pfb_dns_cert_check_panel([['server' => 'doq://dns.example', 'host' => 'dns.example', 'addresses' => ['192.0.2.1', '192.0.2.2'],
			'checked' => FALSE, 'failed' => TRUE, 'transport' => 'doq', 'hostCovered' => FALSE, 'reason' => 'doq: timeout: no recent network activity']]);
		$this->assertStringNotContainsString('Not checked', $html);
		$this->assertStringContainsString('The DoQ handshake failed: doq: timeout: no recent network activity', $html);
		foreach (['dns.example', '192.0.2.1', '192.0.2.2'] as $item) {
			$this->assertSame(1, preg_match('~<li data-item="' . preg_quote($item, '~') . '">(.*?)</li>~', $html, $m), "{$item} is listed");
			$this->assertSame(0, substr_count($m[1], self::RED), "{$item}: no certificate was read, so no mark");
		}
	}
}
