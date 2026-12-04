<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410 (independent review of #4414): a forced transport whose handshake failed read no certificate, so it shows why and no
 * certificate marks; and every server name and item the panels show is escaped, in text and in attributes.
 */
#[CoversFunction('pfb_dns_cert_check_panel')]
#[CoversFunction('pfb_dns_upstream_panel')]
final class PfbDnsReviewFindingsTest extends TestCase
{
	private const GREEN = 'fa-check-circle text-success';
	private const RED = 'fa-times-circle text-danger';

	public function testAForcedTransportThatFailedShowsWhyAndNoCertificateMarks(): void
	{
		$html = pfb_dns_cert_check_panel([['server' => 'dot://dns.test:853', 'host' => 'dns.test', 'addresses' => ['192.0.2.1'], 'checked' => FALSE,
			'failed' => TRUE, 'transport' => 'dot', 'hostCovered' => FALSE, 'reason' => 'dot: dial tcp 192.0.2.1:853: connect: connection refused']]);
		$this->assertStringContainsString('The DoT handshake failed: dot: dial tcp 192.0.2.1:853: connect: connection refused', $html);
		$this->assertSame([0, 0], [substr_count($html, self::GREEN), substr_count($html, self::RED)], 'no certificate was read: no mark');
	}

	public function testServerNamesAndItemsAreEscapedInTextAndAttributes(): void
	{
		$evil = 'x"><script>alert(1)</script>';
		$cert = pfb_dns_cert_check_panel([['server' => "dot://{$evil}", 'host' => $evil, 'addresses' => ['192.0.2.1'], 'checked' => TRUE,
			'transport' => 'dot', 'hostCovered' => TRUE, 'covered' => []]]);
		$up = pfb_dns_upstream_panel(['serving' => TRUE, 'routes' => [['route' => 'default', 'servers' => [['server' => "dot://{$evil}", 'up' => TRUE]]]]]);
		foreach (['certificate check' => $cert, 'upstream servers' => $up] as $panel => $html) {
			$this->assertStringNotContainsString('<script>', $html, "{$panel}: no raw script");
			$this->assertStringNotContainsString('x">', $html, "{$panel}: no quote that ends an attribute");
			$this->assertStringContainsString('dot://x&quot;&gt;&lt;script&gt;', $html, "{$panel}: the server name, escaped");
		}
		$this->assertStringContainsString('data-item="x&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"', $cert, 'the item attribute, escaped');
	}
}
