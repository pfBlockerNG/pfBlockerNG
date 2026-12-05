<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PfbDnsUpstreamPanelsTest.php';

/**
 * issue #4410: a DoH result says which HTTP version answered, DoH3 (HTTP/3) or DoH2 (HTTP/2), never DoH alone, in the upstream state
 * and in the save-time check. A row that forces its transport and does not work is shown as that transport failing, with why, not
 * as "Not checked".
 */
#[CoversFunction('pfb_dns_transport_label')]
#[CoversFunction('pfb_dns_server_check_table')]
#[CoversFunction('pfb_dns_upstream_panel')]
final class PfbDnsTransportLabelsTest extends TestCase
{
	public function testADoHResultNamesItsHTTPVersion(): void
	{
		$this->assertSame('DoH3 (HTTP/3)', pfb_dns_transport_label('doh3'));
		$this->assertSame('DoH2 (HTTP/2)', pfb_dns_transport_label('doh2'));
		$this->assertSame('DoH (HTTP/3 and HTTP/2)', pfb_dns_transport_label('doh'), 'a forced DoH that failed both versions');
		$html = pfb_dns_upstream_panel(['serving' => TRUE, 'routes' => [['route' => 'default', 'servers' => [
			['server' => 'doh://dns.example', 'transport' => 'doh2', 'up' => TRUE]]]]]);
		$this->assertStringContainsString('DoH2 (HTTP/2)', $html, 'the upstream state names the version');
		$html = pfb_dns_server_check_table([['server' => 'auto://dns.example', 'host' => 'dns.example', 'addresses' => [
			['address' => '192.0.2.1', 'works' => TRUE, 'transport' => 'doh3']]]]);
		$this->assertStringContainsString('<td>DoH3 (HTTP/3)</td>', $html, 'the check names the version that answered');
	}

	public function testAForcedTransportThatDoesNotWorkIsShownFailing(): void
	{
		$html = pfb_dns_server_check_table([['server' => 'doq://dns.example', 'host' => 'dns.example', 'addresses' => [
			['address' => '192.0.2.1', 'works' => FALSE, 'transport' => 'doq', 'reason' => 'doq: timeout: no recent network activity']]]]);
		$this->assertStringNotContainsString('Not checked', $html);
		$this->assertSame([['dns.example', '192.0.2.1', 'DoQ', 'fails', 'doq: timeout: no recent network activity']],
			PfbDnsUpstreamPanelsTest::rows($html));
	}
}
