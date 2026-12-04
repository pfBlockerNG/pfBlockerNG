<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: DNS General shows each upstream server's state as Core reports it, and after a save what each encrypted server's
 * certificate covers: a green tick on each covered item (the host name, each address), no mark on one it does not cover while it
 * covers another, red marks on every item when it covers none, and "Not checked" for a server that could not be reached.
 */
#[CoversFunction('pfb_dns_upstream_panel')]
#[CoversFunction('pfb_dns_cert_check_panel')]
final class PfbDnsUpstreamPanelsTest extends TestCase
{
	private const GREEN = 'fa-check-circle text-success';
	private const RED = 'fa-times-circle text-danger';

	/** @return array<string, array{array<string, mixed>, array<string, string>}> */
	public static function certificates(): array
	{
		$check = ['server' => 'encrypted://dns.test', 'host' => 'dns.test', 'addresses' => ['192.0.2.1', '192.0.2.2'], 'checked' => TRUE,
			'transport' => 'dot', 'hostCovered' => FALSE, 'covered' => []];
		return [
			'the host name only' => [['hostCovered' => TRUE] + $check, ['dns.test' => 'green', '192.0.2.1' => 'none', '192.0.2.2' => 'none']],
			'the addresses only' => [['covered' => ['192.0.2.1', '192.0.2.2']] + $check, ['dns.test' => 'none', '192.0.2.1' => 'green', '192.0.2.2' => 'green']],
			'some addresses'     => [['covered' => ['192.0.2.2']] + $check, ['dns.test' => 'none', '192.0.2.1' => 'none', '192.0.2.2' => 'green']],
			'neither'            => [$check, ['dns.test' => 'red', '192.0.2.1' => 'red', '192.0.2.2' => 'red']],
		];
	}

	/**
	 * @param array<string, mixed> $check
	 * @param array<string, string> $marks
	 */
	#[DataProvider('certificates')]
	public function testEachItemTheCertificateCoversIsTickedAndOnlyACertificateCoveringNoneIsRed(array $check, array $marks): void
	{
		$html = pfb_dns_cert_check_panel([$check]);
		$this->assertStringContainsString('id="pfb-dns-certcheck"', $html);
		$this->assertStringContainsString('DoT', $html, 'the transport whose certificate was read');
		foreach ($marks as $item => $mark) {
			$this->assertSame(1, preg_match('~<li data-item="' . preg_quote($item, '~') . '">(.*?)</li>~', $html, $m), "{$item} is listed");
			$this->assertSame(['green' => [1, 0], 'red' => [0, 1], 'none' => [0, 0]][$mark],
			    [substr_count($m[1], self::GREEN), substr_count($m[1], self::RED)], "{$item}: {$mark}");
		}
	}

	public function testAServerThatCouldNotBeReachedIsNotChecked(): void
	{
		$html = pfb_dns_cert_check_panel([['server' => 'encrypted://192.0.2.9', 'host' => '', 'addresses' => ['192.0.2.9'], 'checked' => FALSE,
			'hostCovered' => FALSE, 'reason' => 'dot: dial tcp 192.0.2.9:853: i/o timeout']]);
		$this->assertStringContainsString('Not checked', $html);
		$this->assertStringContainsString('i/o timeout', $html, 'the reason');
		$this->assertSame([0, 0], [substr_count($html, self::GREEN), substr_count($html, self::RED)], 'no mark on a server not checked');
	}

	public function testTheUpstreamPanelShowsEachServersTransportHealthAndLastErrorEscaped(): void
	{
		$this->assertStringContainsString('id="pfb-dns-upstreams-unavailable"', pfb_dns_upstream_panel(NULL), 'Core did not answer');
		$this->assertStringContainsString('id="pfb-dns-upstreams-none"', pfb_dns_upstream_panel(['serving' => FALSE, 'routes' => NULL]));
		$html = pfb_dns_upstream_panel(['serving' => TRUE, 'unbound' => TRUE, 'fallbackActive' => TRUE, 'routes' => [
			['route' => 'fallback', 'servers' => [['server' => 'encrypted://192.0.2.1#dns.test', 'transport' => 'doh2', 'up' => TRUE,
				'lastError' => 'doq: <timeout>']]],
			['route' => 'domain:corp.example', 'servers' => [['server' => 'udp://10.0.0.53:53', 'up' => FALSE,
				'downUntil' => '2026-12-04T13:00:30Z']]]]]);
		$this->assertStringContainsString('Fallback (in use)', $html);
		$this->assertStringContainsString('corp.example', $html);
		$this->assertStringContainsString('DoH over HTTP/2', $html);
		$this->assertStringContainsString('doq: &lt;timeout&gt;', $html, 'the last error, escaped');
		$this->assertMatchesRegularExpression('~Down until [^<]*2026~', $html);
	}
}
